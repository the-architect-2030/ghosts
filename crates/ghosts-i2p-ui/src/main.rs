//! Linux Slint client for the Ghosts-I2P daemon. Runs as a separate process, keeps
//! IPC/formatting on a worker thread, and reconnects to the local Unix control
//! socket; closing the UI never stops the daemon.
slint::include_modules!();

mod model;

use ghosts_i2p_client::daemon_client::{
    ConfigSnapshot, ConfigUpdate, DaemonClient, TunnelConfigUpdate,
};
use model::{
    ConfigEditorValues, ConfigPreset, DashboardModel, WindowGeometry, clamp_dashboard_page,
    font_scale_label, load_ui_preferences, load_window_geometry, next_reconnect_backoff,
    next_window_geometry, parse_font_scale, parse_refresh_interval, refresh_interval_label,
    save_ui_preferences, save_window_geometry, tray_click_should_hide, worker_poll_interval_ms,
    write_diagnostics_file,
};
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Default)]
struct LogFilter {
    level: String,
    source: String,
    query: String,
    version: u64,
    paused: bool,
}

#[derive(Default)]
struct PeerFilter {
    query: String,
    transport: String,
    version: u64,
}

#[derive(Default)]
struct NetDbFilter {
    query: String,
    kind: String,
    page: u64,
    version: u64,
}

const NETDB_PAGE_SIZE: u64 = 100;

fn current_peer_filter(filter: &Arc<Mutex<PeerFilter>>) -> (String, String, u64) {
    filter
        .lock()
        .map(|value| (value.query.clone(), value.transport.clone(), value.version))
        .unwrap_or_default()
}

fn current_netdb_filter(filter: &Arc<Mutex<NetDbFilter>>) -> (String, String, u64, u64) {
    filter
        .lock()
        .map(|value| {
            (
                value.query.clone(),
                if value.kind.is_empty() {
                    "all".to_owned()
                } else {
                    value.kind.clone()
                },
                value.page,
                value.version,
            )
        })
        .unwrap_or_else(|_| (String::new(), "all".to_owned(), 0, 0))
}

fn current_log_filter(filter: &Arc<Mutex<LogFilter>>) -> (String, String, String) {
    filter
        .lock()
        .map(|value| {
            (
                value.level.clone(),
                value.source.clone(),
                value.query.clone(),
            )
        })
        .unwrap_or_default()
}

fn logs_paused(filter: &Arc<Mutex<LogFilter>>) -> bool {
    filter.lock().map(|value| value.paused).unwrap_or(false)
}

struct ViewData {
    live: bool,
    loaded: bool,
    network: i32,
    bytes: i32,
    published: String,
    state_kind: i32,
    state_label: String,
    state_detail: String,
    version: String,
    uptime: String,
    network_text: String,
    descriptor_text: String,
    peers: String,
    ntcp: String,
    netdb: String,
    tunnel: String,
    tunnel_pending: String,
    transit_tunnels: String,
    transit_note: String,
    streams: String,
    client: String,
    services: String,
    forwarders: String,
    ssu2: String,
    hosts: String,
    bandwidth: String,
    country: String,
    country_summary: String,
    country_status: String,
    netdb_floodfills: String,
    netdb_countries: String,
    netdb_page_text: String,
    netdb_page_count: i32,
    tunnel_rows: Vec<Vec<String>>,
    peer_rows: Vec<Vec<String>>,
    netdb_rows: Vec<Vec<String>>,
    country_rows: Vec<Vec<String>>,
    service_rows: Vec<Vec<String>>,
    destination_rows: Vec<Vec<String>>,
    stream_rows: Vec<Vec<String>>,
    log_rows: Vec<Vec<String>>,
    services_list: String,
    destinations_list: String,
    peers_list: String,
    tunnels_list: String,
    logs: String,
    config_log_level: String,
    config_share: String,
    config_ntp: String,
    config_path: String,
    config_network: String,
    config_note: String,
    config_apply_note: String,
    runtime_policy: String,
    credential_status: String,
    tunnel_config: String,
    editor_log_level: String,
    editor_bandwidth: String,
    editor_share: String,
    editor_ntp_enabled: String,
    editor_ntp_interval: String,
    editor_ntp_servers: String,
    editor_port: String,
    editor_ipv4: String,
    editor_ipv6: String,
    editor_nat: String,
    editor_upnp_enabled: String,
    editor_upnp_name: String,
    editor_host: String,
    editor_ntcp2_enabled: String,
    editor_ntcp2_published: String,
    editor_ntcp2_port: String,
    editor_ssu2_enabled: String,
    editor_ssu2_published: String,
    editor_ssu2_port: String,
    editor_addressbook_enabled: String,
    editor_sam_enabled: String,
    editor_sam_address: String,
    editor_sam_port: String,
    editor_sam_udp_port: String,
    editor_bob_enabled: String,
    editor_bob_address: String,
    editor_bob_port: String,
    editor_i2cp_enabled: String,
    editor_i2cp_address: String,
    editor_i2cp_port: String,
    editor_persist_profiles: String,
    editor_persist_addressbook: String,
    editor_persist_netdb_interval: String,
    editor_notransit: String,
    editor_max_transit_tunnels: String,
    editor_i2pcontrol_enabled: String,
    editor_i2pcontrol_address: String,
    editor_i2pcontrol_port: String,
    editor_i2pcontrol_cert: String,
    editor_i2pcontrol_key: String,
    editor_i2pcontrol_password: String,
    editor_certs_dir: String,
    editor_httpproxy_enabled: String,
    editor_httpproxy_address: String,
    editor_httpproxy_port: String,
    editor_socksproxy_enabled: String,
    editor_socksproxy_address: String,
    editor_socksproxy_port: String,
    editor_http_enabled: String,
    editor_http_address: String,
    editor_http_port: String,
    editor_http_auth: String,
    editor_http_user: String,
    editor_http_strict_headers: String,
    editor_http_hostname: String,
    editor_http_webroot: String,
    editor_http_lang: String,
    editor_http_show_total_tcsr: String,
    editor_http_theme: String,
    editor_http_password: String,
    editor_trust_enabled: String,
    editor_trust_hidden: String,
    editor_family: String,
    editor_trust_family: String,
    editor_trust_routers: String,
    editor_exploratory_outbound_length: String,
    editor_exploratory_outbound_quantity: String,
    editor_exploratory_inbound_length: String,
    editor_exploratory_inbound_quantity: String,
    editor_httpproxy_inbound_length: String,
    editor_httpproxy_outbound_length: String,
    editor_httpproxy_inbound_quantity: String,
    editor_httpproxy_outbound_quantity: String,
    editor_httpproxy_profile: String,
    editor_httpproxy_max_window: String,
    editor_httpproxy_close_idle_ms: String,
    editor_httpproxy_new_dest_on_resume: String,
    editor_socksproxy_inbound_length: String,
    editor_socksproxy_outbound_length: String,
    editor_socksproxy_inbound_quantity: String,
    editor_socksproxy_outbound_quantity: String,
    editor_socksproxy_profile: String,
    editor_socksproxy_max_window: String,
    editor_socksproxy_close_idle_ms: String,
    editor_socksproxy_new_dest_on_resume: String,
    editor_shareddest_inbound_length: String,
    editor_shareddest_outbound_length: String,
    editor_shareddest_inbound_quantity: String,
    editor_shareddest_outbound_quantity: String,
    editor_shareddest_profile: String,
}

impl ViewData {
    fn offline(published: String) -> Self {
        Self {
            live: false,
            loaded: false,
            network: 0,
            bytes: 0,
            published,
            state_kind: 0,
            state_label: "Offline".into(),
            state_detail: "Daemon unavailable; waiting for the local control socket.".into(),
            version: "—".into(),
            uptime: "—".into(),
            network_text: "—".into(),
            descriptor_text: "—".into(),
            peers: "0".into(),
            ntcp: "0".into(),
            netdb: "0".into(),
            tunnel: "0 / 0".into(),
            tunnel_pending: "0 / 0".into(),
            transit_tunnels: "—".into(),
            transit_note: "transit relays".into(),
            streams: "0".into(),
            client: "0 / 0".into(),
            services: "None".into(),
            forwarders: "None".into(),
            ssu2: "Disabled".into(),
            hosts: "0".into(),
            bandwidth: "—".into(),
            country: "Unknown".into(),
            country_summary: "No daemon snapshot loaded.".into(),
            country_status: "No daemon snapshot loaded.".into(),
            netdb_floodfills: "—".into(),
            netdb_countries: "—".into(),
            netdb_page_text: "No router list loaded yet.".into(),
            netdb_page_count: 1,
            tunnel_rows: Vec::new(),
            peer_rows: Vec::new(),
            netdb_rows: Vec::new(),
            country_rows: Vec::new(),
            service_rows: Vec::new(),
            destination_rows: Vec::new(),
            stream_rows: Vec::new(),
            log_rows: Vec::new(),
            services_list: "No daemon snapshot loaded.".into(),
            destinations_list: "No daemon snapshot loaded.".into(),
            peers_list: "No daemon snapshot loaded.".into(),
            tunnels_list: "No daemon snapshot loaded.".into(),
            logs: "No log entries yet.".into(),
            config_log_level: "—".into(),
            config_share: "—".into(),
            config_ntp: "—".into(),
            config_path: "—".into(),
            config_network: "—".into(),
            config_note: String::new(),
            config_apply_note: String::new(),
            runtime_policy: "No daemon snapshot loaded.".into(),
            credential_status: "No daemon snapshot loaded.".into(),
            tunnel_config: "No daemon snapshot loaded.".into(),
            editor_log_level: "info".into(),
            editor_bandwidth: "32".into(),
            editor_share: "100".into(),
            editor_ntp_enabled: "false".into(),
            editor_ntp_interval: "72".into(),
            editor_ntp_servers: String::new(),
            editor_port: "0".into(),
            editor_ipv4: "true".into(),
            editor_ipv6: "false".into(),
            editor_nat: "true".into(),
            editor_upnp_enabled: "false".into(),
            editor_upnp_name: "Ghosts-I2P".into(),
            editor_host: "".into(),
            editor_ntcp2_enabled: "true".into(),
            editor_ntcp2_published: "true".into(),
            editor_ntcp2_port: "0".into(),
            editor_ssu2_enabled: "true".into(),
            editor_ssu2_published: "true".into(),
            editor_ssu2_port: "0".into(),
            editor_addressbook_enabled: "true".into(),
            editor_sam_enabled: "false".into(),
            editor_sam_address: "127.0.0.1".into(),
            editor_sam_port: "17656".into(),
            editor_sam_udp_port: "0".into(),
            editor_bob_enabled: "false".into(),
            editor_bob_address: "127.0.0.1".into(),
            editor_bob_port: "12827".into(),
            editor_i2cp_enabled: "false".into(),
            editor_i2cp_address: "127.0.0.1".into(),
            editor_i2cp_port: "17654".into(),
            editor_persist_profiles: "true".into(),
            editor_persist_addressbook: "true".into(),
            editor_persist_netdb_interval: "60".into(),
            editor_notransit: "false".into(),
            editor_max_transit_tunnels: "3500".into(),
            editor_i2pcontrol_enabled: "false".into(),
            editor_i2pcontrol_address: "127.0.0.1".into(),
            editor_i2pcontrol_port: "17650".into(),
            editor_i2pcontrol_cert: "i2pcontrol.crt.pem".into(),
            editor_i2pcontrol_key: "i2pcontrol.key.pem".into(),
            editor_i2pcontrol_password: String::new(),
            editor_certs_dir: String::new(),
            editor_httpproxy_enabled: "false".into(),
            editor_httpproxy_address: "127.0.0.1".into(),
            editor_httpproxy_port: "14444".into(),
            editor_socksproxy_enabled: "false".into(),
            editor_socksproxy_address: "127.0.0.1".into(),
            editor_socksproxy_port: "14447".into(),
            editor_http_enabled: "false".into(),
            editor_http_address: "127.0.0.1".into(),
            editor_http_port: "17070".into(),
            editor_http_auth: "false".into(),
            editor_http_user: "i2pd".into(),
            editor_http_strict_headers: "true".into(),
            editor_http_hostname: "localhost".into(),
            editor_http_webroot: "/".into(),
            editor_http_lang: "english".into(),
            editor_http_show_total_tcsr: "false".into(),
            editor_http_theme: "light".into(),
            editor_http_password: String::new(),
            editor_trust_enabled: "false".into(),
            editor_trust_hidden: "false".into(),
            editor_family: String::new(),
            editor_trust_family: String::new(),
            editor_trust_routers: String::new(),
            editor_exploratory_outbound_length: "2".into(),
            editor_exploratory_outbound_quantity: "3".into(),
            editor_exploratory_inbound_length: "2".into(),
            editor_exploratory_inbound_quantity: "3".into(),
            editor_httpproxy_inbound_length: "3".into(),
            editor_httpproxy_outbound_length: "3".into(),
            editor_httpproxy_inbound_quantity: "5".into(),
            editor_httpproxy_outbound_quantity: "5".into(),
            editor_httpproxy_profile: "1".into(),
            editor_httpproxy_max_window: "512".into(),
            editor_httpproxy_close_idle_ms: "0".into(),
            editor_httpproxy_new_dest_on_resume: "false".into(),
            editor_socksproxy_inbound_length: "3".into(),
            editor_socksproxy_outbound_length: "3".into(),
            editor_socksproxy_inbound_quantity: "5".into(),
            editor_socksproxy_outbound_quantity: "5".into(),
            editor_socksproxy_profile: "1".into(),
            editor_socksproxy_max_window: "512".into(),
            editor_socksproxy_close_idle_ms: "0".into(),
            editor_socksproxy_new_dest_on_resume: "false".into(),
            editor_shareddest_inbound_length: "3".into(),
            editor_shareddest_outbound_length: "3".into(),
            editor_shareddest_inbound_quantity: "3".into(),
            editor_shareddest_outbound_quantity: "3".into(),
            editor_shareddest_profile: "2".into(),
        }
    }

    fn from_model(model: &DashboardModel, peer_query: &str, peer_transport: &str) -> Option<Self> {
        let snapshot = model.snapshot.as_ref()?;
        let runtime = &snapshot.runtime;
        let config = &snapshot.config;
        Some(Self {
            live: true,
            loaded: true,
            network: i32::from(u8::try_from(runtime.network).unwrap_or(2)),
            bytes: i32::try_from(runtime.descriptor_bytes).unwrap_or(i32::MAX),
            published: format!("{} · {}", runtime.status, runtime.version),
            state_kind: 2,
            state_label: "Live".into(),
            state_detail: format!(
                "Connected to the local Ghosts-I2P daemon · revision {}",
                snapshot.revision
            ),
            version: runtime.version.clone(),
            uptime: model.uptime_text(),
            network_text: format!("Network {}", runtime.network),
            descriptor_text: format!("{} bytes", runtime.descriptor_bytes),
            peers: runtime.peers.to_string(),
            ntcp: runtime.ntcp_connections.to_string(),
            netdb: runtime.netdb_routers.to_string(),
            tunnel: format!("{} / {}", runtime.outbound_tunnels, runtime.inbound_tunnels),
            tunnel_pending: format!(
                "{} / {}",
                runtime.outbound_tunnel_pending, runtime.inbound_tunnel_pending
            ),
            transit_tunnels: model.transit_tunnels_text(),
            transit_note: model.transit_note_text(),
            streams: runtime.streams.to_string(),
            client: format!(
                "{} / {}",
                runtime.client_connections, runtime.client_listeners
            ),
            services: model.enabled_services_text(),
            forwarders: model.forwarders_text(),
            ssu2: if runtime.ssu2_enabled {
                "Enabled"
            } else {
                "Disabled"
            }
            .into(),
            hosts: runtime.address_book_entries.to_string(),
            bandwidth: format!("{} KiB/s", runtime.bandwidth_kbps),
            country: model.country_badge_text(),
            country_summary: model.country_summary_text_filtered(peer_query, peer_transport),
            country_status: model.country_table_status_filtered(peer_query, peer_transport),
            netdb_floodfills: model.netdb_floodfills_text(),
            netdb_countries: model.netdb_countries_text(),
            netdb_page_text: model.netdb_page_text(),
            netdb_page_count: i32::try_from(model.netdb_page_count())
                .unwrap_or(i32::MAX)
                .max(1),
            tunnel_rows: model.tunnels_table_rows(),
            peer_rows: model.peers_table_rows_filtered(peer_query, peer_transport),
            netdb_rows: model.netdb_table_rows(),
            country_rows: model.country_table_rows_filtered(peer_query, peer_transport),
            service_rows: model.services_table_rows(),
            destination_rows: model.destinations_table_rows(),
            stream_rows: model.streams_table_rows(),
            log_rows: model.logs_table_rows_filtered("", "", ""),
            services_list: model.services_list_text(),
            destinations_list: model.destinations_list_text(),
            peers_list: model.peers_list_text_filtered(peer_query, peer_transport),
            tunnels_list: model.tunnels_list_text(),
            logs: model.logs_text(),
            config_log_level: config.log_level.clone(),
            config_share: format!("{}%", config.share),
            config_ntp: if config.ntp_enabled {
                format!("Enabled · every {}h", config.ntp_interval_hours)
            } else {
                "Disabled".into()
            },
            config_path: if config.config_path_configured {
                "Configured".into()
            } else {
                "Not configured".into()
            },
            config_network: format!(
                "port {} · ipv4 {} · ipv6 {}",
                config.port, config.ipv4, config.ipv6
            ),
            config_note: model.config_reload_note(),
            config_apply_note: model.config_apply_note(),
            runtime_policy: model.runtime_policy_text(),
            credential_status: model.credential_status_text(),
            tunnel_config: model.tunnel_config_text(),
            editor_log_level: config.log_level.clone(),
            editor_bandwidth: config.bandwidth_kbps.to_string(),
            editor_share: config.share.to_string(),
            editor_ntp_enabled: if config.ntp_enabled { "true" } else { "false" }.into(),
            editor_ntp_interval: config.ntp_interval_hours.to_string(),
            editor_ntp_servers: config.ntp_servers.join(", "),
            editor_port: config.port.to_string(),
            editor_ipv4: if config.ipv4 { "true" } else { "false" }.into(),
            editor_ipv6: if config.ipv6 { "true" } else { "false" }.into(),
            editor_nat: if config.nat { "true" } else { "false" }.into(),
            editor_upnp_enabled: if config.upnp_enabled { "true" } else { "false" }.into(),
            editor_upnp_name: config.upnp_name.clone(),
            editor_host: config.host.clone(),
            editor_ntcp2_enabled: if config.ntcp2_enabled {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_ntcp2_published: if config.ntcp2_published {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_ntcp2_port: config.ntcp2_port.to_string(),
            editor_ssu2_enabled: if config.ssu2_enabled { "true" } else { "false" }.into(),
            editor_ssu2_published: if config.ssu2_published {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_ssu2_port: config.ssu2_port.to_string(),
            editor_addressbook_enabled: if config.addressbook_enabled {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_sam_enabled: if config.sam_enabled { "true" } else { "false" }.into(),
            editor_sam_address: config.sam_address.clone(),
            editor_sam_port: config.sam_port.to_string(),
            editor_sam_udp_port: config.sam_udp_port.to_string(),
            editor_bob_enabled: if config.bob_enabled { "true" } else { "false" }.into(),
            editor_bob_address: config.bob_address.clone(),
            editor_bob_port: config.bob_port.to_string(),
            editor_i2cp_enabled: if config.i2cp_enabled { "true" } else { "false" }.into(),
            editor_i2cp_address: config.i2cp_address.clone(),
            editor_i2cp_port: config.i2cp_port.to_string(),
            editor_persist_profiles: if config.persist_profiles {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_persist_addressbook: if config.persist_addressbook {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_persist_netdb_interval: config.persist_netdb_interval_seconds.to_string(),
            editor_notransit: if config.notransit { "true" } else { "false" }.into(),
            editor_max_transit_tunnels: config.max_transit_tunnels.to_string(),
            editor_i2pcontrol_enabled: if config.i2pcontrol_enabled {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_i2pcontrol_address: config.i2pcontrol_address.clone(),
            editor_i2pcontrol_port: config.i2pcontrol_port.to_string(),
            editor_i2pcontrol_cert: config.i2pcontrol_cert.clone(),
            editor_i2pcontrol_key: config.i2pcontrol_key.clone(),
            // Write-only secrets are never loaded back from a snapshot.
            editor_i2pcontrol_password: String::new(),
            editor_certs_dir: config.certs_dir.clone(),
            editor_httpproxy_enabled: if config.httpproxy_enabled {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_httpproxy_address: config.httpproxy_address.clone(),
            editor_httpproxy_port: config.httpproxy_port.to_string(),
            editor_socksproxy_enabled: if config.socksproxy_enabled {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_socksproxy_address: config.socksproxy_address.clone(),
            editor_socksproxy_port: config.socksproxy_port.to_string(),
            editor_http_enabled: if config.http_enabled { "true" } else { "false" }.into(),
            editor_http_address: config.http_address.clone(),
            editor_http_port: config.http_port.to_string(),
            editor_http_auth: if config.http_auth { "true" } else { "false" }.into(),
            editor_http_user: config.http_user.clone(),
            editor_http_strict_headers: if config.http_strict_headers {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_http_hostname: config.http_hostname.clone(),
            editor_http_webroot: config.http_webroot.clone(),
            editor_http_lang: config.http_lang.clone(),
            editor_http_show_total_tcsr: if config.http_show_total_tcsr {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_http_theme: config.http_theme.clone(),
            editor_http_password: String::new(),
            editor_trust_enabled: if config.trust_enabled {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_trust_hidden: if config.trust_hidden { "true" } else { "false" }.into(),
            editor_family: config.family.clone(),
            editor_trust_family: config.trust_family.clone(),
            editor_trust_routers: config.trust_routers.join(", "),
            editor_exploratory_outbound_length: config.exploratory_outbound_length.to_string(),
            editor_exploratory_outbound_quantity: config.exploratory_outbound_quantity.to_string(),
            editor_exploratory_inbound_length: config.exploratory_inbound_length.to_string(),
            editor_exploratory_inbound_quantity: config.exploratory_inbound_quantity.to_string(),
            editor_httpproxy_inbound_length: config.httpproxy_inbound_length.to_string(),
            editor_httpproxy_outbound_length: config.httpproxy_outbound_length.to_string(),
            editor_httpproxy_inbound_quantity: config.httpproxy_inbound_quantity.to_string(),
            editor_httpproxy_outbound_quantity: config.httpproxy_outbound_quantity.to_string(),
            editor_httpproxy_profile: config.httpproxy_profile.to_string(),
            editor_httpproxy_max_window: config.httpproxy_max_window.to_string(),
            editor_httpproxy_close_idle_ms: config.httpproxy_close_idle_ms.to_string(),
            editor_httpproxy_new_dest_on_resume: if config.httpproxy_new_dest_on_resume {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_socksproxy_inbound_length: config.socksproxy_inbound_length.to_string(),
            editor_socksproxy_outbound_length: config.socksproxy_outbound_length.to_string(),
            editor_socksproxy_inbound_quantity: config.socksproxy_inbound_quantity.to_string(),
            editor_socksproxy_outbound_quantity: config.socksproxy_outbound_quantity.to_string(),
            editor_socksproxy_profile: config.socksproxy_profile.to_string(),
            editor_socksproxy_max_window: config.socksproxy_max_window.to_string(),
            editor_socksproxy_close_idle_ms: config.socksproxy_close_idle_ms.to_string(),
            editor_socksproxy_new_dest_on_resume: if config.socksproxy_new_dest_on_resume {
                "true"
            } else {
                "false"
            }
            .into(),
            editor_shareddest_inbound_length: config.shareddest_inbound_length.to_string(),
            editor_shareddest_outbound_length: config.shareddest_outbound_length.to_string(),
            editor_shareddest_inbound_quantity: config.shareddest_inbound_quantity.to_string(),
            editor_shareddest_outbound_quantity: config.shareddest_outbound_quantity.to_string(),
            editor_shareddest_profile: config.shareddest_profile.to_string(),
        })
    }
}

fn table_model(rows: Vec<Vec<String>>) -> slint::ModelRc<TableRow> {
    let rows = rows
        .into_iter()
        .map(|cells| {
            let mut cells = cells.into_iter();
            TableRow {
                c0: cells.next().unwrap_or_default().into(),
                c1: cells.next().unwrap_or_default().into(),
                c2: cells.next().unwrap_or_default().into(),
                c3: cells.next().unwrap_or_default().into(),
                c4: cells.next().unwrap_or_default().into(),
                c5: cells.next().unwrap_or_default().into(),
                c6: cells.next().unwrap_or_default().into(),
            }
        })
        .collect::<Vec<_>>();
    slint::ModelRc::new(slint::VecModel::from(rows))
}

fn publish(dashboard: &Dashboard, view: ViewData, init_editor: bool) {
    dashboard.set_live(view.live);
    dashboard.set_loaded(view.loaded);
    dashboard.set_network(view.network);
    dashboard.set_bytes(view.bytes);
    dashboard.set_published(view.published.into());
    dashboard.set_state_kind(view.state_kind);
    dashboard.set_state_label(view.state_label.into());
    dashboard.set_state_detail(view.state_detail.into());
    dashboard.set_version_text(view.version.into());
    dashboard.set_uptime_text(view.uptime.into());
    dashboard.set_network_text(view.network_text.into());
    dashboard.set_descriptor_text(view.descriptor_text.into());
    dashboard.set_peers_text(view.peers.into());
    dashboard.set_ntcp_text(view.ntcp.into());
    dashboard.set_netdb_text(view.netdb.into());
    dashboard.set_tunnel_text(view.tunnel.into());
    dashboard.set_tunnel_pending_text(view.tunnel_pending.into());
    dashboard.set_transit_tunnels_text(view.transit_tunnels.into());
    dashboard.set_transit_note(view.transit_note.into());
    dashboard.set_streams_text(view.streams.into());
    dashboard.set_client_text(view.client.into());
    dashboard.set_services_text(view.services.into());
    dashboard.set_forwarders_text(view.forwarders.into());
    dashboard.set_ssu2_text(view.ssu2.into());
    dashboard.set_hosts_text(view.hosts.into());
    dashboard.set_bandwidth_current(view.bandwidth.into());
    dashboard.set_country_text(view.country.into());
    dashboard.set_country_summary_text(view.country_summary.into());
    dashboard.set_country_status_text(view.country_status.into());
    dashboard.set_netdb_floodfills_text(view.netdb_floodfills.into());
    dashboard.set_netdb_countries_text(view.netdb_countries.into());
    dashboard.set_netdb_page_text(view.netdb_page_text.into());
    dashboard.set_netdb_page_count(view.netdb_page_count);
    dashboard.set_tunnel_rows(table_model(view.tunnel_rows));
    dashboard.set_peer_rows(table_model(view.peer_rows));
    dashboard.set_netdb_router_rows(table_model(view.netdb_rows));
    dashboard.set_country_rows(table_model(view.country_rows));
    dashboard.set_service_rows(table_model(view.service_rows));
    dashboard.set_destination_rows(table_model(view.destination_rows));
    dashboard.set_stream_rows(table_model(view.stream_rows));
    dashboard.set_log_rows(table_model(view.log_rows));
    dashboard.set_services_list_text(view.services_list.into());
    dashboard.set_destinations_list_text(view.destinations_list.into());
    dashboard.set_peers_list_text(view.peers_list.into());
    dashboard.set_tunnels_list_text(view.tunnels_list.into());
    dashboard.set_logs_text(view.logs.into());
    dashboard.set_config_log_level(view.config_log_level.into());
    dashboard.set_config_share(view.config_share.into());
    dashboard.set_config_ntp(view.config_ntp.into());
    dashboard.set_config_path(view.config_path.into());
    dashboard.set_config_network(view.config_network.into());
    dashboard.set_config_note(view.config_note.into());
    dashboard.set_config_apply_note(view.config_apply_note.into());
    dashboard.set_runtime_policy_text(view.runtime_policy.into());
    dashboard.set_credential_status_text(view.credential_status.into());
    dashboard.set_tf_list_text(view.tunnel_config.into());
    if init_editor {
        dashboard.set_cfg_log_level_input(view.editor_log_level.into());
        dashboard.set_cfg_bandwidth_input(view.editor_bandwidth.into());
        dashboard.set_cfg_share_input(view.editor_share.into());
        dashboard.set_cfg_ntp_enabled_input(view.editor_ntp_enabled.into());
        dashboard.set_cfg_ntp_interval_input(view.editor_ntp_interval.into());
        dashboard.set_cfg_ntp_servers_input(view.editor_ntp_servers.into());
        dashboard.set_cfg_port_input(view.editor_port.into());
        dashboard.set_cfg_ipv4_input(view.editor_ipv4.into());
        dashboard.set_cfg_ipv6_input(view.editor_ipv6.into());
        dashboard.set_cfg_nat_input(view.editor_nat.into());
        dashboard.set_cfg_upnp_enabled_input(view.editor_upnp_enabled.into());
        dashboard.set_cfg_upnp_name_input(view.editor_upnp_name.into());
        dashboard.set_cfg_host_input(view.editor_host.into());
        dashboard.set_cfg_ntcp2_enabled_input(view.editor_ntcp2_enabled.into());
        dashboard.set_cfg_ntcp2_published_input(view.editor_ntcp2_published.into());
        dashboard.set_cfg_ntcp2_port_input(view.editor_ntcp2_port.into());
        dashboard.set_cfg_ssu2_enabled_input(view.editor_ssu2_enabled.into());
        dashboard.set_cfg_ssu2_published_input(view.editor_ssu2_published.into());
        dashboard.set_cfg_ssu2_port_input(view.editor_ssu2_port.into());
        dashboard.set_cfg_addressbook_enabled_input(view.editor_addressbook_enabled.into());
        dashboard.set_cfg_sam_enabled_input(view.editor_sam_enabled.into());
        dashboard.set_cfg_sam_address_input(view.editor_sam_address.into());
        dashboard.set_cfg_sam_port_input(view.editor_sam_port.into());
        dashboard.set_cfg_sam_udp_port_input(view.editor_sam_udp_port.into());
        dashboard.set_cfg_bob_enabled_input(view.editor_bob_enabled.into());
        dashboard.set_cfg_bob_address_input(view.editor_bob_address.into());
        dashboard.set_cfg_bob_port_input(view.editor_bob_port.into());
        dashboard.set_cfg_i2cp_enabled_input(view.editor_i2cp_enabled.into());
        dashboard.set_cfg_i2cp_address_input(view.editor_i2cp_address.into());
        dashboard.set_cfg_i2cp_port_input(view.editor_i2cp_port.into());
        dashboard.set_cfg_persist_profiles_input(view.editor_persist_profiles.into());
        dashboard.set_cfg_persist_addressbook_input(view.editor_persist_addressbook.into());
        dashboard.set_cfg_persist_netdb_interval_input(view.editor_persist_netdb_interval.into());
        dashboard.set_cfg_notransit_input(view.editor_notransit.into());
        dashboard.set_cfg_max_transit_tunnels_input(view.editor_max_transit_tunnels.into());
        dashboard.set_cfg_trust_enabled_input(view.editor_trust_enabled.into());
        dashboard.set_cfg_trust_hidden_input(view.editor_trust_hidden.into());
        dashboard.set_cfg_family_input(view.editor_family.into());
        dashboard.set_cfg_trust_family_input(view.editor_trust_family.into());
        dashboard.set_cfg_trust_routers_input(view.editor_trust_routers.into());
        dashboard.set_cfg_i2pcontrol_enabled_input(view.editor_i2pcontrol_enabled.into());
        dashboard.set_cfg_i2pcontrol_address_input(view.editor_i2pcontrol_address.into());
        dashboard.set_cfg_i2pcontrol_port_input(view.editor_i2pcontrol_port.into());
        dashboard.set_cfg_i2pcontrol_cert_input(view.editor_i2pcontrol_cert.into());
        dashboard.set_cfg_i2pcontrol_key_input(view.editor_i2pcontrol_key.into());
        dashboard.set_cfg_i2pcontrol_password_input(view.editor_i2pcontrol_password.into());
        dashboard.set_cfg_certs_dir_input(view.editor_certs_dir.into());
        dashboard.set_cfg_httpproxy_enabled_input(view.editor_httpproxy_enabled.into());
        dashboard.set_cfg_httpproxy_address_input(view.editor_httpproxy_address.into());
        dashboard.set_cfg_httpproxy_port_input(view.editor_httpproxy_port.into());
        dashboard.set_cfg_socksproxy_enabled_input(view.editor_socksproxy_enabled.into());
        dashboard.set_cfg_socksproxy_address_input(view.editor_socksproxy_address.into());
        dashboard.set_cfg_socksproxy_port_input(view.editor_socksproxy_port.into());
        dashboard.set_cfg_http_enabled_input(view.editor_http_enabled.into());
        dashboard.set_cfg_http_address_input(view.editor_http_address.into());
        dashboard.set_cfg_http_port_input(view.editor_http_port.into());
        dashboard.set_cfg_http_auth_input(view.editor_http_auth.into());
        dashboard.set_cfg_http_user_input(view.editor_http_user.into());
        dashboard.set_cfg_http_strict_headers_input(view.editor_http_strict_headers.into());
        dashboard.set_cfg_http_hostname_input(view.editor_http_hostname.into());
        dashboard.set_cfg_http_webroot_input(view.editor_http_webroot.into());
        dashboard.set_cfg_http_lang_input(view.editor_http_lang.into());
        dashboard.set_cfg_http_show_total_tcsr_input(view.editor_http_show_total_tcsr.into());
        dashboard.set_cfg_http_theme_input(view.editor_http_theme.into());
        dashboard.set_cfg_http_password_input(view.editor_http_password.into());
        dashboard.set_cfg_exploratory_outbound_length_input(
            view.editor_exploratory_outbound_length.into(),
        );
        dashboard.set_cfg_exploratory_outbound_quantity_input(
            view.editor_exploratory_outbound_quantity.into(),
        );
        dashboard.set_cfg_exploratory_inbound_length_input(
            view.editor_exploratory_inbound_length.into(),
        );
        dashboard.set_cfg_exploratory_inbound_quantity_input(
            view.editor_exploratory_inbound_quantity.into(),
        );
        dashboard
            .set_cfg_httpproxy_inbound_length_input(view.editor_httpproxy_inbound_length.into());
        dashboard
            .set_cfg_httpproxy_outbound_length_input(view.editor_httpproxy_outbound_length.into());
        dashboard.set_cfg_httpproxy_inbound_quantity_input(
            view.editor_httpproxy_inbound_quantity.into(),
        );
        dashboard.set_cfg_httpproxy_outbound_quantity_input(
            view.editor_httpproxy_outbound_quantity.into(),
        );
        dashboard.set_cfg_httpproxy_profile_input(view.editor_httpproxy_profile.into());
        dashboard.set_cfg_httpproxy_max_window_input(view.editor_httpproxy_max_window.into());
        dashboard.set_cfg_httpproxy_close_idle_ms_input(view.editor_httpproxy_close_idle_ms.into());
        dashboard.set_cfg_httpproxy_new_dest_on_resume_input(
            view.editor_httpproxy_new_dest_on_resume.into(),
        );
        dashboard
            .set_cfg_socksproxy_inbound_length_input(view.editor_socksproxy_inbound_length.into());
        dashboard.set_cfg_socksproxy_outbound_length_input(
            view.editor_socksproxy_outbound_length.into(),
        );
        dashboard.set_cfg_socksproxy_inbound_quantity_input(
            view.editor_socksproxy_inbound_quantity.into(),
        );
        dashboard.set_cfg_socksproxy_outbound_quantity_input(
            view.editor_socksproxy_outbound_quantity.into(),
        );
        dashboard.set_cfg_socksproxy_profile_input(view.editor_socksproxy_profile.into());
        dashboard.set_cfg_socksproxy_max_window_input(view.editor_socksproxy_max_window.into());
        dashboard
            .set_cfg_socksproxy_close_idle_ms_input(view.editor_socksproxy_close_idle_ms.into());
        dashboard.set_cfg_socksproxy_new_dest_on_resume_input(
            view.editor_socksproxy_new_dest_on_resume.into(),
        );
        dashboard
            .set_cfg_shareddest_inbound_length_input(view.editor_shareddest_inbound_length.into());
        dashboard.set_cfg_shareddest_outbound_length_input(
            view.editor_shareddest_outbound_length.into(),
        );
        dashboard.set_cfg_shareddest_inbound_quantity_input(
            view.editor_shareddest_inbound_quantity.into(),
        );
        dashboard.set_cfg_shareddest_outbound_quantity_input(
            view.editor_shareddest_outbound_quantity.into(),
        );
        dashboard.set_cfg_shareddest_profile_input(view.editor_shareddest_profile.into());
    }
}

/// Fill only the policy fields owned by a configuration preset. Nothing is
/// sent to the daemon here; Preview/Validate/Apply remain explicit actions.
fn fill_config_preset(dashboard: &Dashboard, name: &str) -> Result<String, String> {
    let preset = ConfigPreset::from_value(name).ok_or_else(|| {
        "Choose low bandwidth, balanced or high throughput to fill preset fields; custom leaves the editor unchanged."
            .to_owned()
    })?;
    let values = preset.values();
    let flag = |value: bool| if value { "true" } else { "false" };
    dashboard.set_cfg_bandwidth_input(values.bandwidth.to_string().into());
    dashboard.set_cfg_share_input(values.share.to_string().into());
    dashboard.set_cfg_notransit_input(flag(values.notransit).into());
    dashboard.set_cfg_max_transit_tunnels_input(values.max_transit_tunnels.to_string().into());
    dashboard.set_cfg_exploratory_outbound_length_input(
        values.exploratory_outbound_length.to_string().into(),
    );
    dashboard.set_cfg_exploratory_outbound_quantity_input(
        values.exploratory_outbound_quantity.to_string().into(),
    );
    dashboard.set_cfg_exploratory_inbound_length_input(
        values.exploratory_inbound_length.to_string().into(),
    );
    dashboard.set_cfg_exploratory_inbound_quantity_input(
        values.exploratory_inbound_quantity.to_string().into(),
    );
    dashboard
        .set_cfg_httpproxy_inbound_length_input(values.httpproxy_inbound_length.to_string().into());
    dashboard.set_cfg_httpproxy_outbound_length_input(
        values.httpproxy_outbound_length.to_string().into(),
    );
    dashboard.set_cfg_httpproxy_inbound_quantity_input(
        values.httpproxy_inbound_quantity.to_string().into(),
    );
    dashboard.set_cfg_httpproxy_outbound_quantity_input(
        values.httpproxy_outbound_quantity.to_string().into(),
    );
    dashboard.set_cfg_httpproxy_profile_input(values.httpproxy_profile.to_string().into());
    dashboard.set_cfg_httpproxy_max_window_input(values.httpproxy_max_window.to_string().into());
    dashboard
        .set_cfg_httpproxy_close_idle_ms_input(values.httpproxy_close_idle_ms.to_string().into());
    dashboard.set_cfg_httpproxy_new_dest_on_resume_input(
        flag(values.httpproxy_new_dest_on_resume).into(),
    );
    dashboard.set_cfg_socksproxy_inbound_length_input(
        values.socksproxy_inbound_length.to_string().into(),
    );
    dashboard.set_cfg_socksproxy_outbound_length_input(
        values.socksproxy_outbound_length.to_string().into(),
    );
    dashboard.set_cfg_socksproxy_inbound_quantity_input(
        values.socksproxy_inbound_quantity.to_string().into(),
    );
    dashboard.set_cfg_socksproxy_outbound_quantity_input(
        values.socksproxy_outbound_quantity.to_string().into(),
    );
    dashboard.set_cfg_socksproxy_profile_input(values.socksproxy_profile.to_string().into());
    dashboard.set_cfg_socksproxy_max_window_input(values.socksproxy_max_window.to_string().into());
    dashboard
        .set_cfg_socksproxy_close_idle_ms_input(values.socksproxy_close_idle_ms.to_string().into());
    dashboard.set_cfg_socksproxy_new_dest_on_resume_input(
        flag(values.socksproxy_new_dest_on_resume).into(),
    );
    dashboard.set_cfg_shareddest_inbound_length_input(
        values.shareddest_inbound_length.to_string().into(),
    );
    dashboard.set_cfg_shareddest_outbound_length_input(
        values.shareddest_outbound_length.to_string().into(),
    );
    dashboard.set_cfg_shareddest_inbound_quantity_input(
        values.shareddest_inbound_quantity.to_string().into(),
    );
    dashboard.set_cfg_shareddest_outbound_quantity_input(
        values.shareddest_outbound_quantity.to_string().into(),
    );
    dashboard.set_cfg_shareddest_profile_input(values.shareddest_profile.to_string().into());
    Ok(format!(
        "Loaded {} preset: {}. Policy fields only; choose Preview changes before Apply.",
        preset.label(),
        preset.description()
    ))
}

fn read_config_editor(dashboard: &Dashboard) -> Result<ConfigEditorValues, String> {
    let log_level = dashboard.get_cfg_log_level_input().trim().to_owned();
    if !matches!(
        log_level.as_str(),
        "debug" | "info" | "warn" | "error" | "critical" | "none"
    ) {
        return Err("Log level must be debug/info/warn/error/critical/none".to_owned());
    }
    let bandwidth = dashboard
        .get_cfg_bandwidth_input()
        .trim()
        .parse::<u64>()
        .map_err(|_| "Bandwidth must be a number".to_owned())?;
    let share = dashboard
        .get_cfg_share_input()
        .trim()
        .parse::<u64>()
        .map_err(|_| "Share must be a number".to_owned())?;
    let ntp_enabled = match dashboard
        .get_cfg_ntp_enabled_input()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "true" => true,
        "false" => false,
        _ => return Err("NTP enabled must be true or false".to_owned()),
    };
    let ntp_interval = dashboard
        .get_cfg_ntp_interval_input()
        .trim()
        .parse::<u64>()
        .map_err(|_| "NTP interval must be a number".to_owned())?;
    let servers = dashboard
        .get_cfg_ntp_servers_input()
        .split(',')
        .map(str::trim)
        .filter(|server| !server.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let port = dashboard
        .get_cfg_port_input()
        .trim()
        .parse::<u16>()
        .map_err(|_| "Port must be 0..65535".to_owned())?;
    let bool_input = |text: String, label: &str| match text.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("{label} must be true or false")),
    };
    let ipv4 = bool_input(dashboard.get_cfg_ipv4_input().to_string(), "IPv4")?;
    let ipv6 = bool_input(dashboard.get_cfg_ipv6_input().to_string(), "IPv6")?;
    if !ipv4 && !ipv6 {
        return Err("At least one of IPv4/IPv6 must be true".to_owned());
    }
    let persist_profiles = bool_input(
        dashboard.get_cfg_persist_profiles_input().to_string(),
        "Persist profiles",
    )?;
    let persist_addressbook = bool_input(
        dashboard.get_cfg_persist_addressbook_input().to_string(),
        "Persist address book",
    )?;
    let persist_netdb_interval_seconds = dashboard
        .get_cfg_persist_netdb_interval_input()
        .trim()
        .parse::<u32>()
        .map_err(|_| "NetDb persist interval must be 15..1800 seconds".to_owned())?;
    if !(15..=1800).contains(&persist_netdb_interval_seconds) {
        return Err("NetDb persist interval must be 15..1800 seconds".to_owned());
    }
    let notransit = bool_input(dashboard.get_cfg_notransit_input().to_string(), "Notransit")?;
    let max_transit_tunnels = dashboard
        .get_cfg_max_transit_tunnels_input()
        .trim()
        .parse::<u32>()
        .map_err(|_| "Max transit tunnels must be 2..25000".to_owned())?;
    if !(2..=25_000).contains(&max_transit_tunnels) {
        return Err("Max transit tunnels must be 2..25000".to_owned());
    }
    let trust_enabled = bool_input(
        dashboard.get_cfg_trust_enabled_input().to_string(),
        "Trust enabled",
    )?;
    let trust_hidden = bool_input(
        dashboard.get_cfg_trust_hidden_input().to_string(),
        "Trust hidden",
    )?;
    if trust_hidden && !trust_enabled {
        return Err("Hidden mode requires trust enabled".to_owned());
    }
    let family = dashboard.get_cfg_family_input().trim().to_owned();
    let trust_family = dashboard.get_cfg_trust_family_input().trim().to_owned();
    let trust_routers = dashboard
        .get_cfg_trust_routers_input()
        .split(|character: char| character == ',' || character.is_whitespace())
        .filter(|router| !router.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if trust_routers.len() > 64 {
        return Err("At most 64 trusted routers are supported".to_owned());
    }
    let exploratory_outbound_length = dashboard
        .get_cfg_exploratory_outbound_length_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "exploratory_outbound_length must be 1..8".to_owned())?;
    if !(1..=8).contains(&exploratory_outbound_length) {
        return Err("exploratory_outbound_length must be 1..8".to_owned());
    }
    let exploratory_outbound_quantity = dashboard
        .get_cfg_exploratory_outbound_quantity_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "exploratory_outbound_quantity must be 0..16".to_owned())?;
    if !(0..=16).contains(&exploratory_outbound_quantity) {
        return Err("exploratory_outbound_quantity must be 0..16".to_owned());
    }
    let exploratory_inbound_length = dashboard
        .get_cfg_exploratory_inbound_length_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "exploratory_inbound_length must be 1..8".to_owned())?;
    if !(1..=8).contains(&exploratory_inbound_length) {
        return Err("exploratory_inbound_length must be 1..8".to_owned());
    }
    let exploratory_inbound_quantity = dashboard
        .get_cfg_exploratory_inbound_quantity_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "exploratory_inbound_quantity must be 0..16".to_owned())?;
    if !(0..=16).contains(&exploratory_inbound_quantity) {
        return Err("exploratory_inbound_quantity must be 0..16".to_owned());
    }
    let httpproxy_inbound_length = dashboard
        .get_cfg_httpproxy_inbound_length_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "httpproxy_inbound_length must be 1..7".to_owned())?;
    if !(1..=7).contains(&httpproxy_inbound_length) {
        return Err("httpproxy_inbound_length must be 1..7".to_owned());
    }
    let httpproxy_outbound_length = dashboard
        .get_cfg_httpproxy_outbound_length_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "httpproxy_outbound_length must be 1..7".to_owned())?;
    if !(1..=7).contains(&httpproxy_outbound_length) {
        return Err("httpproxy_outbound_length must be 1..7".to_owned());
    }
    let httpproxy_inbound_quantity = dashboard
        .get_cfg_httpproxy_inbound_quantity_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "httpproxy_inbound_quantity must be 1..16".to_owned())?;
    if !(1..=16).contains(&httpproxy_inbound_quantity) {
        return Err("httpproxy_inbound_quantity must be 1..16".to_owned());
    }
    let httpproxy_outbound_quantity = dashboard
        .get_cfg_httpproxy_outbound_quantity_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "httpproxy_outbound_quantity must be 1..16".to_owned())?;
    if !(1..=16).contains(&httpproxy_outbound_quantity) {
        return Err("httpproxy_outbound_quantity must be 1..16".to_owned());
    }
    let httpproxy_profile = dashboard
        .get_cfg_httpproxy_profile_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "httpproxy_profile must be 1..2".to_owned())?;
    if !(1..=2).contains(&httpproxy_profile) {
        return Err("httpproxy_profile must be 1..2".to_owned());
    }
    let httpproxy_max_window = dashboard
        .get_cfg_httpproxy_max_window_input()
        .trim()
        .parse::<u16>()
        .map_err(|_| "httpproxy_max_window must be 1..512".to_owned())?;
    if !(1..=512).contains(&httpproxy_max_window) {
        return Err("httpproxy_max_window must be 1..512".to_owned());
    }
    let httpproxy_close_idle_ms = dashboard
        .get_cfg_httpproxy_close_idle_ms_input()
        .trim()
        .parse::<u64>()
        .map_err(|_| "httpproxy_close_idle_ms must be 0..86400000".to_owned())?;
    if !(0..=86400000).contains(&httpproxy_close_idle_ms) {
        return Err("httpproxy_close_idle_ms must be 0..86400000".to_owned());
    }
    let httpproxy_new_dest_on_resume = bool_input(
        dashboard
            .get_cfg_httpproxy_new_dest_on_resume_input()
            .to_string(),
        "httpproxy_new_dest_on_resume",
    )?;
    let socksproxy_inbound_length = dashboard
        .get_cfg_socksproxy_inbound_length_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "socksproxy_inbound_length must be 1..7".to_owned())?;
    if !(1..=7).contains(&socksproxy_inbound_length) {
        return Err("socksproxy_inbound_length must be 1..7".to_owned());
    }
    let socksproxy_outbound_length = dashboard
        .get_cfg_socksproxy_outbound_length_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "socksproxy_outbound_length must be 1..7".to_owned())?;
    if !(1..=7).contains(&socksproxy_outbound_length) {
        return Err("socksproxy_outbound_length must be 1..7".to_owned());
    }
    let socksproxy_inbound_quantity = dashboard
        .get_cfg_socksproxy_inbound_quantity_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "socksproxy_inbound_quantity must be 1..16".to_owned())?;
    if !(1..=16).contains(&socksproxy_inbound_quantity) {
        return Err("socksproxy_inbound_quantity must be 1..16".to_owned());
    }
    let socksproxy_outbound_quantity = dashboard
        .get_cfg_socksproxy_outbound_quantity_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "socksproxy_outbound_quantity must be 1..16".to_owned())?;
    if !(1..=16).contains(&socksproxy_outbound_quantity) {
        return Err("socksproxy_outbound_quantity must be 1..16".to_owned());
    }
    let socksproxy_profile = dashboard
        .get_cfg_socksproxy_profile_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "socksproxy_profile must be 1..2".to_owned())?;
    if !(1..=2).contains(&socksproxy_profile) {
        return Err("socksproxy_profile must be 1..2".to_owned());
    }
    let socksproxy_max_window = dashboard
        .get_cfg_socksproxy_max_window_input()
        .trim()
        .parse::<u16>()
        .map_err(|_| "socksproxy_max_window must be 1..512".to_owned())?;
    if !(1..=512).contains(&socksproxy_max_window) {
        return Err("socksproxy_max_window must be 1..512".to_owned());
    }
    let socksproxy_close_idle_ms = dashboard
        .get_cfg_socksproxy_close_idle_ms_input()
        .trim()
        .parse::<u64>()
        .map_err(|_| "socksproxy_close_idle_ms must be 0..86400000".to_owned())?;
    if !(0..=86400000).contains(&socksproxy_close_idle_ms) {
        return Err("socksproxy_close_idle_ms must be 0..86400000".to_owned());
    }
    let socksproxy_new_dest_on_resume = bool_input(
        dashboard
            .get_cfg_socksproxy_new_dest_on_resume_input()
            .to_string(),
        "socksproxy_new_dest_on_resume",
    )?;
    let shareddest_inbound_length = dashboard
        .get_cfg_shareddest_inbound_length_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "shareddest_inbound_length must be 1..7".to_owned())?;
    if !(1..=7).contains(&shareddest_inbound_length) {
        return Err("shareddest_inbound_length must be 1..7".to_owned());
    }
    let shareddest_outbound_length = dashboard
        .get_cfg_shareddest_outbound_length_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "shareddest_outbound_length must be 1..7".to_owned())?;
    if !(1..=7).contains(&shareddest_outbound_length) {
        return Err("shareddest_outbound_length must be 1..7".to_owned());
    }
    let shareddest_inbound_quantity = dashboard
        .get_cfg_shareddest_inbound_quantity_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "shareddest_inbound_quantity must be 1..16".to_owned())?;
    if !(1..=16).contains(&shareddest_inbound_quantity) {
        return Err("shareddest_inbound_quantity must be 1..16".to_owned());
    }
    let shareddest_outbound_quantity = dashboard
        .get_cfg_shareddest_outbound_quantity_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "shareddest_outbound_quantity must be 1..16".to_owned())?;
    if !(1..=16).contains(&shareddest_outbound_quantity) {
        return Err("shareddest_outbound_quantity must be 1..16".to_owned());
    }
    let shareddest_profile = dashboard
        .get_cfg_shareddest_profile_input()
        .trim()
        .parse::<u8>()
        .map_err(|_| "shareddest_profile must be 1..2".to_owned())?;
    if !(1..=2).contains(&shareddest_profile) {
        return Err("shareddest_profile must be 1..2".to_owned());
    }
    if httpproxy_new_dest_on_resume && httpproxy_close_idle_ms == 0 {
        return Err("HTTP proxy newDestOnResume requires nonzero closeIdleTime".to_owned());
    }
    if socksproxy_new_dest_on_resume && socksproxy_close_idle_ms == 0 {
        return Err("SOCKS proxy newDestOnResume requires nonzero closeIdleTime".to_owned());
    }
    let httpproxy_enabled = bool_input(
        dashboard.get_cfg_httpproxy_enabled_input().to_string(),
        "HTTP proxy enabled",
    )?;
    let parse_listen_ip = |text: String, label: &str| -> Result<String, String> {
        text.trim()
            .parse::<std::net::IpAddr>()
            .map(|address| address.to_string())
            .map_err(|_| format!("{label} must be an IP address"))
    };
    let parse_listen_port = |text: String, label: &str| -> Result<u16, String> {
        text.trim()
            .parse::<u16>()
            .map_err(|_| format!("{label} must be 0..65535"))
    };
    let httpproxy_address = parse_listen_ip(
        dashboard.get_cfg_httpproxy_address_input().to_string(),
        "HTTP proxy address",
    )?;
    let httpproxy_port = parse_listen_port(
        dashboard.get_cfg_httpproxy_port_input().to_string(),
        "HTTP proxy port",
    )?;
    let socksproxy_enabled = bool_input(
        dashboard.get_cfg_socksproxy_enabled_input().to_string(),
        "SOCKS proxy enabled",
    )?;
    let socksproxy_address = parse_listen_ip(
        dashboard.get_cfg_socksproxy_address_input().to_string(),
        "SOCKS proxy address",
    )?;
    let socksproxy_port = parse_listen_port(
        dashboard.get_cfg_socksproxy_port_input().to_string(),
        "SOCKS proxy port",
    )?;
    let http_enabled = bool_input(
        dashboard.get_cfg_http_enabled_input().to_string(),
        "Web console enabled",
    )?;
    let http_address = parse_listen_ip(
        dashboard.get_cfg_http_address_input().to_string(),
        "Web console address",
    )?;
    let http_port = parse_listen_port(
        dashboard.get_cfg_http_port_input().to_string(),
        "Web console port",
    )?;
    let http_auth = bool_input(
        dashboard.get_cfg_http_auth_input().to_string(),
        "Web console auth",
    )?;
    let http_strict_headers = bool_input(
        dashboard.get_cfg_http_strict_headers_input().to_string(),
        "Web console strict headers",
    )?;
    let http_show_total_tcsr = bool_input(
        dashboard.get_cfg_http_show_total_tcsr_input().to_string(),
        "Web console show total TCSR",
    )?;
    let http_user = dashboard.get_cfg_http_user_input().trim().to_owned();
    if http_user.is_empty() || http_user.len() > 128 || http_user.chars().any(char::is_control) {
        return Err("Web console user must be 1..128 non-control characters".to_owned());
    }
    let http_hostname = dashboard.get_cfg_http_hostname_input().trim().to_owned();
    if http_hostname.is_empty()
        || http_hostname.len() > 253
        || http_hostname
            .bytes()
            .any(|byte| !byte.is_ascii_graphic() || byte == b'/' || byte == b'@')
    {
        return Err("Web console hostname must be a bounded ASCII host".to_owned());
    }
    let http_webroot = dashboard.get_cfg_http_webroot_input().trim().to_owned();
    if http_webroot.is_empty()
        || http_webroot.len() > 128
        || !http_webroot.starts_with('/')
        || http_webroot
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
        || http_webroot.split('/').any(|part| part == "..")
    {
        return Err("Web console webroot must start with / and contain no spaces or ..".to_owned());
    }
    let http_lang = dashboard.get_cfg_http_lang_input().trim().to_owned();
    if !matches!(
        http_lang.as_str(),
        "english" | "german" | "spanish" | "french" | "italian" | "russian"
    ) {
        return Err("Web console language is not supported".to_owned());
    }
    let http_theme = dashboard.get_cfg_http_theme_input().trim().to_owned();
    if !matches!(http_theme.as_str(), "light" | "dark") {
        return Err("Web console theme must be light or dark".to_owned());
    }
    let http_password = dashboard.get_cfg_http_password_input().to_string();
    if http_password.len() > 256 || http_password.chars().any(char::is_control) {
        return Err(
            "Web console password must be at most 256 characters without control characters"
                .to_owned(),
        );
    }
    let i2pcontrol_enabled = bool_input(
        dashboard.get_cfg_i2pcontrol_enabled_input().to_string(),
        "I2PControl enabled",
    )?;
    let i2pcontrol_address = dashboard
        .get_cfg_i2pcontrol_address_input()
        .trim()
        .parse::<std::net::IpAddr>()
        .map_err(|_| "I2PControl address must be an IP address".to_owned())?
        .to_string();
    let i2pcontrol_port = dashboard
        .get_cfg_i2pcontrol_port_input()
        .trim()
        .parse::<u16>()
        .map_err(|_| "I2PControl port must be 0..65535".to_owned())?;
    let parse_path = |value: String, label: &str, allow_empty: bool| -> Result<String, String> {
        let value = value.trim().to_owned();
        if (!allow_empty && value.is_empty())
            || value.len() > 1024
            || value.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(format!("{label} must be a bounded path"));
        }
        Ok(value)
    };
    let i2pcontrol_cert = parse_path(
        dashboard.get_cfg_i2pcontrol_cert_input().to_string(),
        "I2PControl certificate path",
        false,
    )?;
    let i2pcontrol_key = parse_path(
        dashboard.get_cfg_i2pcontrol_key_input().to_string(),
        "I2PControl key path",
        false,
    )?;
    let i2pcontrol_password = dashboard.get_cfg_i2pcontrol_password_input().to_string();
    if !i2pcontrol_password.is_empty()
        && (i2pcontrol_password.len() > 256
            || i2pcontrol_password.trim() != i2pcontrol_password
            || i2pcontrol_password.chars().any(char::is_control))
    {
        return Err(
            "I2PControl password must be 1..256 trimmed characters without control characters"
                .to_owned(),
        );
    }
    let certs_dir = parse_path(
        dashboard.get_cfg_certs_dir_input().to_string(),
        "Reseed certificate directory",
        true,
    )?;
    let nat = bool_input(dashboard.get_cfg_nat_input().to_string(), "NAT")?;
    let upnp_enabled = bool_input(
        dashboard.get_cfg_upnp_enabled_input().to_string(),
        "UPnP enabled",
    )?;
    let upnp_name = dashboard.get_cfg_upnp_name_input().trim().to_owned();
    if upnp_name.is_empty()
        || upnp_name.len() > 64
        || !upnp_name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return Err("UPnP name must be 1..64 printable characters".to_owned());
    }
    let host = dashboard.get_cfg_host_input().trim().to_owned();
    let host = if host.is_empty() {
        String::new()
    } else if let Ok(address) = host.parse::<std::net::IpAddr>() {
        address.to_string()
    } else if let Ok(address) = host.parse::<std::net::SocketAddr>() {
        if address.port() == 0 {
            return Err("Host port must be 1..65535".to_owned());
        }
        address.to_string()
    } else {
        return Err("Host must be empty, an IP address, or IP:port".to_owned());
    };
    let ntcp2_enabled = bool_input(
        dashboard.get_cfg_ntcp2_enabled_input().to_string(),
        "NTCP2 enabled",
    )?;
    let ntcp2_published = bool_input(
        dashboard.get_cfg_ntcp2_published_input().to_string(),
        "NTCP2 published",
    )?;
    let ntcp2_port = parse_listen_port(
        dashboard.get_cfg_ntcp2_port_input().to_string(),
        "NTCP2 port",
    )?;
    let ssu2_enabled = bool_input(
        dashboard.get_cfg_ssu2_enabled_input().to_string(),
        "SSU2 enabled",
    )?;
    let ssu2_published = bool_input(
        dashboard.get_cfg_ssu2_published_input().to_string(),
        "SSU2 published",
    )?;
    let ssu2_port =
        parse_listen_port(dashboard.get_cfg_ssu2_port_input().to_string(), "SSU2 port")?;
    let addressbook_enabled = bool_input(
        dashboard.get_cfg_addressbook_enabled_input().to_string(),
        "Address book enabled",
    )?;
    let sam_enabled = bool_input(
        dashboard.get_cfg_sam_enabled_input().to_string(),
        "SAM enabled",
    )?;
    let sam_address = parse_listen_ip(
        dashboard.get_cfg_sam_address_input().to_string(),
        "SAM address",
    )?;
    let sam_port = parse_listen_port(dashboard.get_cfg_sam_port_input().to_string(), "SAM port")?;
    let sam_udp_port = parse_listen_port(
        dashboard.get_cfg_sam_udp_port_input().to_string(),
        "SAM UDP port",
    )?;
    let bob_enabled = bool_input(
        dashboard.get_cfg_bob_enabled_input().to_string(),
        "BOB enabled",
    )?;
    let bob_address = parse_listen_ip(
        dashboard.get_cfg_bob_address_input().to_string(),
        "BOB address",
    )?;
    let bob_port = parse_listen_port(dashboard.get_cfg_bob_port_input().to_string(), "BOB port")?;
    let i2cp_enabled = bool_input(
        dashboard.get_cfg_i2cp_enabled_input().to_string(),
        "I2CP enabled",
    )?;
    let i2cp_address = parse_listen_ip(
        dashboard.get_cfg_i2cp_address_input().to_string(),
        "I2CP address",
    )?;
    let i2cp_port =
        parse_listen_port(dashboard.get_cfg_i2cp_port_input().to_string(), "I2CP port")?;
    Ok(ConfigEditorValues {
        log_level,
        bandwidth,
        share,
        ntp_enabled,
        ntp_interval,
        servers,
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
        i2pcontrol_enabled,
        i2pcontrol_address,
        i2pcontrol_port,
        i2pcontrol_cert,
        i2pcontrol_key,
        i2pcontrol_password,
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

fn config_update(values: &ConfigEditorValues) -> ConfigUpdate {
    ConfigUpdate {
        bandwidth_kbps: values.bandwidth,
        log_level: values.log_level.clone(),
        share: values.share,
        ntp_enabled: values.ntp_enabled,
        ntp_interval_hours: values.ntp_interval,
        ntp_servers: values.servers.clone(),
        port: values.port,
        ipv4: values.ipv4,
        ipv6: values.ipv6,
        nat: values.nat,
        upnp_enabled: values.upnp_enabled,
        upnp_name: values.upnp_name.clone(),
        host: values.host.clone(),
        ntcp2_enabled: values.ntcp2_enabled,
        ntcp2_published: values.ntcp2_published,
        ntcp2_port: values.ntcp2_port,
        ssu2_enabled: values.ssu2_enabled,
        ssu2_published: values.ssu2_published,
        ssu2_port: values.ssu2_port,
        addressbook_enabled: values.addressbook_enabled,
        sam_enabled: values.sam_enabled,
        sam_address: values.sam_address.clone(),
        sam_port: values.sam_port,
        sam_udp_port: values.sam_udp_port,
        bob_enabled: values.bob_enabled,
        bob_address: values.bob_address.clone(),
        bob_port: values.bob_port,
        i2cp_enabled: values.i2cp_enabled,
        i2cp_address: values.i2cp_address.clone(),
        i2cp_port: values.i2cp_port,
        persist_profiles: values.persist_profiles,
        persist_addressbook: values.persist_addressbook,
        persist_netdb_interval_seconds: values.persist_netdb_interval_seconds,
        trust_enabled: values.trust_enabled,
        trust_hidden: values.trust_hidden,
        trust_routers: values.trust_routers.clone(),
        family: values.family.clone(),
        trust_family: values.trust_family.clone(),
        notransit: values.notransit,
        max_transit_tunnels: values.max_transit_tunnels,
        i2pcontrol_enabled: values.i2pcontrol_enabled,
        i2pcontrol_address: values.i2pcontrol_address.clone(),
        i2pcontrol_port: values.i2pcontrol_port,
        i2pcontrol_cert: values.i2pcontrol_cert.clone(),
        i2pcontrol_key: values.i2pcontrol_key.clone(),
        certs_dir: values.certs_dir.clone(),
        httpproxy_enabled: values.httpproxy_enabled,
        httpproxy_address: values.httpproxy_address.clone(),
        httpproxy_port: values.httpproxy_port,
        socksproxy_enabled: values.socksproxy_enabled,
        socksproxy_address: values.socksproxy_address.clone(),
        socksproxy_port: values.socksproxy_port,
        http_enabled: values.http_enabled,
        http_address: values.http_address.clone(),
        http_port: values.http_port,
        http_auth: values.http_auth,
        http_user: values.http_user.clone(),
        http_strict_headers: values.http_strict_headers,
        http_hostname: values.http_hostname.clone(),
        http_webroot: values.http_webroot.clone(),
        http_lang: values.http_lang.clone(),
        http_show_total_tcsr: values.http_show_total_tcsr,
        http_theme: values.http_theme.clone(),
        http_password: values.http_password.clone(),
        i2pcontrol_password: values.i2pcontrol_password.clone(),
        exploratory_outbound_length: values.exploratory_outbound_length,
        exploratory_outbound_quantity: values.exploratory_outbound_quantity,
        exploratory_inbound_length: values.exploratory_inbound_length,
        exploratory_inbound_quantity: values.exploratory_inbound_quantity,
        httpproxy_inbound_length: values.httpproxy_inbound_length,
        httpproxy_outbound_length: values.httpproxy_outbound_length,
        httpproxy_inbound_quantity: values.httpproxy_inbound_quantity,
        httpproxy_outbound_quantity: values.httpproxy_outbound_quantity,
        httpproxy_profile: values.httpproxy_profile,
        httpproxy_max_window: values.httpproxy_max_window,
        httpproxy_close_idle_ms: values.httpproxy_close_idle_ms,
        httpproxy_new_dest_on_resume: values.httpproxy_new_dest_on_resume,
        socksproxy_inbound_length: values.socksproxy_inbound_length,
        socksproxy_outbound_length: values.socksproxy_outbound_length,
        socksproxy_inbound_quantity: values.socksproxy_inbound_quantity,
        socksproxy_outbound_quantity: values.socksproxy_outbound_quantity,
        socksproxy_profile: values.socksproxy_profile,
        socksproxy_max_window: values.socksproxy_max_window,
        socksproxy_close_idle_ms: values.socksproxy_close_idle_ms,
        socksproxy_new_dest_on_resume: values.socksproxy_new_dest_on_resume,
        shareddest_inbound_length: values.shareddest_inbound_length,
        shareddest_outbound_length: values.shareddest_outbound_length,
        shareddest_inbound_quantity: values.shareddest_inbound_quantity,
        shareddest_outbound_quantity: values.shareddest_outbound_quantity,
        shareddest_profile: values.shareddest_profile,
    }
}

fn diagnostics_state_home() -> Result<PathBuf, String> {
    ghosts_i2p_client::paths::state_home().map_err(|error| error.to_string())
}

fn apply_font_scale(dashboard: &Dashboard, scale: f32) {
    dashboard.global::<Theme>().set_font_scale(scale);
}

fn apply_window_geometry(dashboard: &Dashboard, geometry: WindowGeometry) {
    let window = dashboard.window();
    if geometry.maximized {
        window.set_maximized(true);
    } else {
        window.set_maximized(false);
        window.set_size(slint::LogicalSize::new(
            geometry.width as f32,
            geometry.height as f32,
        ));
    }
}

fn persist_window_geometry(
    dashboard: &Dashboard,
    geometry: &Mutex<WindowGeometry>,
    state_home: Option<&Path>,
) {
    let Some(state_home) = state_home else {
        return;
    };
    let window = dashboard.window();
    if !window.is_visible() || window.is_minimized() {
        return;
    }
    let maximized = window.is_maximized();
    let physical = window.size();
    let scale = window.scale_factor();
    let width = if scale > 0.0 {
        (physical.width as f32 / scale).round().max(0.0) as u32
    } else {
        physical.width
    };
    let height = if scale > 0.0 {
        (physical.height as f32 / scale).round().max(0.0) as u32
    } else {
        physical.height
    };
    let Ok(mut current) = geometry.lock() else {
        return;
    };
    if let Some(next) = next_window_geometry(*current, maximized, width, height)
        && save_window_geometry(state_home, next).is_ok()
    {
        *current = next;
    }
}

fn show_dashboard_window(
    dashboard: &Dashboard,
    visible: &AtomicBool,
    geometry: &Mutex<WindowGeometry>,
) {
    let window = dashboard.window();
    if window.is_minimized() {
        window.set_minimized(false);
    }
    let _ = dashboard.show();
    if let Ok(state) = geometry.lock() {
        // Hiding a window to the tray can drop the compositor's maximized
        // state, so reapply the saved geometry when showing it again.
        if state.maximized {
            // On Wayland Slint recreates the window hidden/shown and caches the
            // old maximized state in the adapter; toggling forces winit to ask
            // the compositor to maximize the new window so KDE shows the
            // restored frame instead of a screen-sized normal window.
            window.set_maximized(false);
            window.set_maximized(true);
        } else {
            window.set_maximized(false);
            window.set_size(slint::LogicalSize::new(
                state.width as f32,
                state.height as f32,
            ));
        }
    }
    visible.store(true, Ordering::Relaxed);
}

fn hide_dashboard_window(
    dashboard: &Dashboard,
    visible: &AtomicBool,
    geometry: &Mutex<WindowGeometry>,
    state_home: Option<&Path>,
) {
    persist_window_geometry(dashboard, geometry, state_home);
    let _ = dashboard.hide();
    visible.store(false, Ordering::Relaxed);
}

fn toggle_dashboard_window(
    dashboard: &Dashboard,
    visible: &AtomicBool,
    geometry: &Mutex<WindowGeometry>,
    state_home: Option<&Path>,
) {
    let window = dashboard.window();
    if tray_click_should_hide(window.is_visible(), window.is_minimized()) {
        hide_dashboard_window(dashboard, visible, geometry, state_home);
    } else {
        show_dashboard_window(dashboard, visible, geometry);
    }
}

fn save_diagnostics_file(socket: Option<&Path>, state_home: &Path) -> Result<PathBuf, String> {
    let socket = socket.ok_or_else(|| "No runtime socket".to_owned())?;
    let client = DaemonClient::new(socket);
    let info = client
        .router_info()
        .map_err(|error| format!("RouterInfo query failed: {error}"))?;
    let snapshot = client
        .state_snapshot(None)
        .map_err(|error| format!("StateSnapshot query failed: {error}"))?
        .ok_or_else(|| "Daemon returned no snapshot".to_owned())?;
    let logs = client
        .logs_tail(256, None)
        .map_err(|error| format!("LogsTail query failed: {error}"))?;
    let mut model = DashboardModel::default();
    model.apply_snapshot(snapshot);
    model.apply_logs(logs);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "System clock unavailable".to_owned())?;
    let report = model.diagnostics_report(Some(&info), now);
    write_diagnostics_file(state_home, now, std::process::id(), &report)
}

fn parse_service_max_connections(text: &str) -> Result<u16, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(0);
    }
    let value = text
        .parse::<u16>()
        .map_err(|_| "Max connections must be 0..64".to_owned())?;
    if value > 64 {
        return Err("Max connections must be 0..64".to_owned());
    }
    Ok(value)
}

fn parse_service_local_destination(text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.len() > 128
        || !text.is_ascii()
        || text
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err("Local destination must be a bounded alias or b32 address".to_owned());
    }
    Ok(text.to_owned())
}

fn parse_service_allowed_peers(text: &str) -> Result<Vec<String>, String> {
    let peers = text
        .split(|character: char| character == ',' || character.is_whitespace())
        .filter(|peer| !peer.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if peers.len() > 64 {
        return Err("At most 64 allowed peers are supported".to_owned());
    }
    if peers.iter().any(|peer| peer.len() != 44) {
        return Err("Allowed peers must be 44-character Base64 destination hashes".to_owned());
    }
    Ok(peers)
}

fn parse_tunnel_config_update(dashboard: &Dashboard) -> Result<TunnelConfigUpdate, String> {
    let name = dashboard.get_tf_name_input().trim().to_owned();
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    {
        return Err("Section name must be 1..128 characters of letters, digits, . _ -".to_owned());
    }
    let kind = dashboard.get_tf_kind_input().trim().to_ascii_lowercase();
    if !matches!(kind.as_str(), "client" | "server") {
        return Err("Kind must be client or server".to_owned());
    }
    let address = dashboard.get_tf_address_input().trim().to_owned();
    if address.parse::<std::net::IpAddr>().is_err() {
        return Err("Listen address must be an IP address".to_owned());
    }
    let parse_u16 = |text: String, label: &str| -> Result<u16, String> {
        text.trim()
            .parse::<u16>()
            .map_err(|_| format!("{label} must be 1..65535"))
            .and_then(|value| {
                (value != 0)
                    .then_some(value)
                    .ok_or_else(|| format!("{label} must be 1..65535"))
            })
    };
    let parse_u8 = |text: String, min: u8, max: u8, label: &str| -> Result<u8, String> {
        let value = text
            .trim()
            .parse::<u8>()
            .map_err(|_| format!("{label} must be {min}..{max}"))?;
        if !(min..=max).contains(&value) {
            return Err(format!("{label} must be {min}..{max}"));
        }
        Ok(value)
    };
    let listen_port = parse_u16(
        dashboard.get_tf_listen_port_input().to_string(),
        "Listen port",
    )?;
    let endpoint = dashboard.get_tf_endpoint_input().trim().to_owned();
    if endpoint.is_empty()
        || endpoint.len() > 1024
        || endpoint
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err("Endpoint must be a bounded destination or host".to_owned());
    }
    let endpoint_port = parse_u16(
        dashboard.get_tf_endpoint_port_input().to_string(),
        "Endpoint port",
    )?;
    let keys = dashboard.get_tf_keys_input().trim().to_owned();
    if keys.len() > 4096
        || keys
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        return Err("Keys must be a bounded path/name without whitespace".to_owned());
    }
    let accesslist = parse_service_allowed_peers(&dashboard.get_tf_accesslist_input())?;
    if kind != "server" && !accesslist.is_empty() {
        return Err("Allowed peers are only valid for server sections".to_owned());
    }
    let inbound_length = parse_u8(
        dashboard.get_tf_inbound_length_input().to_string(),
        1,
        7,
        "Inbound hops",
    )?;
    let outbound_length = parse_u8(
        dashboard.get_tf_outbound_length_input().to_string(),
        1,
        7,
        "Outbound hops",
    )?;
    let inbound_quantity = parse_u8(
        dashboard.get_tf_inbound_quantity_input().to_string(),
        1,
        16,
        "Inbound quantity",
    )?;
    let outbound_quantity = parse_u8(
        dashboard.get_tf_outbound_quantity_input().to_string(),
        1,
        16,
        "Outbound quantity",
    )?;
    let profile = parse_u8(
        dashboard.get_tf_profile_input().to_string(),
        1,
        2,
        "Streaming profile",
    )?;
    let max_window_text = dashboard.get_tf_max_window_input().trim().to_owned();
    let max_window = max_window_text
        .parse::<u16>()
        .map_err(|_| "Max window must be 1..512".to_owned())?;
    if !(1..=512).contains(&max_window) {
        return Err("Max window must be 1..512".to_owned());
    }
    let close_idle_ms = dashboard
        .get_tf_close_idle_input()
        .trim()
        .parse::<u64>()
        .map_err(|_| "Close idle ms must be 0..86400000".to_owned())?;
    if close_idle_ms > 86_400_000 {
        return Err("Close idle ms must be 0..86400000".to_owned());
    }
    let new_dest_on_resume = match dashboard
        .get_tf_new_dest_input()
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "true" => true,
        "false" => false,
        _ => return Err("New dest on resume must be true or false".to_owned()),
    };
    if kind == "server" && new_dest_on_resume {
        return Err("New dest on resume only applies to client sections".to_owned());
    }
    if new_dest_on_resume && close_idle_ms == 0 {
        return Err("New dest on resume requires nonzero close idle ms".to_owned());
    }
    let mut extra_lines = Vec::new();
    for item in dashboard.get_tf_extra_input().split(';') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let Some((key, _)) = item.split_once('=') else {
            return Err("Advanced options must be key=value pairs".to_owned());
        };
        let key = key.trim();
        if key.is_empty()
            || key.len() > 128
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            return Err("Advanced option key is invalid".to_owned());
        }
        extra_lines.push(item.to_owned());
    }
    let extra = extra_lines.join("\n");
    if extra.len() > 4096 {
        return Err("Advanced options exceed 4096 bytes".to_owned());
    }
    Ok(TunnelConfigUpdate {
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

fn toast_tone(note: &str) -> i32 {
    let lower = note.to_ascii_lowercase();
    if lower.is_empty() {
        return 0;
    }
    if [
        "failed",
        "error",
        "rejected",
        "invalid",
        "no runtime",
        "cannot",
        "required",
        "unavailable",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
    {
        2
    } else {
        1
    }
}

fn main() {
    let mut minimized = false;
    let mut benchmark = None;
    let mut socket = None;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--minimized" => minimized = true,
            "--help" | "-h" => {
                println!(
                    "Usage: ghosts-i2p-ui [--minimized] [--socket PATH]\n       ghosts-i2p-ui --benchmark [ITERATIONS]\n       ghosts-i2p-ui --version"
                );
                return;
            }
            "--version" | "-V" => {
                println!("ghosts-i2p-ui {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--benchmark" => {
                let iterations = if let Some(next) = args.get(index + 1)
                    && !next.starts_with('-')
                {
                    index += 1;
                    match next.parse::<usize>() {
                        Ok(value) if (1..=1_000_000).contains(&value) => value,
                        _ => {
                            eprintln!("ghosts-i2p-ui: --benchmark iterations must be 1..1000000");
                            std::process::exit(2);
                        }
                    }
                } else {
                    2000
                };
                benchmark = Some(iterations);
            }
            "--socket" => {
                index += 1;
                let Some(path) = args.get(index) else {
                    eprintln!("ghosts-i2p-ui: --socket requires a path");
                    std::process::exit(2);
                };
                socket = Some(PathBuf::from(path));
            }
            _ => {
                eprintln!(
                    "ghosts-i2p-ui: unknown argument; use --minimized [--socket PATH] or --benchmark [ITERATIONS]"
                );
                std::process::exit(2);
            }
        }
        index += 1;
    }
    if let Some(iterations) = benchmark {
        print!("{}", model::run_benchmark(iterations));
        return;
    }
    let socket = socket.or_else(|| {
        DaemonClient::default_socket()
            .ok()
            .map(|client| client.path().to_owned())
    });
    let dashboard = Dashboard::new().expect("create Slint dashboard");
    // Match the installed desktop file basename (`ghosts-i2p-ui.desktop`) so
    // Wayland compositors (KDE/GNOME) can associate the window with its app
    // icon instead of falling back to the generic Wayland placeholder.
    let _ = slint::set_xdg_app_id("ghosts-i2p-ui");
    let tray = Tray::new().expect("create Slint tray icon");
    let window_state_home = diagnostics_state_home().ok();
    let initial_window_geometry = window_state_home
        .as_deref()
        .and_then(load_window_geometry)
        .unwrap_or_default();
    apply_window_geometry(&dashboard, initial_window_geometry);
    let initial_preferences = window_state_home
        .as_deref()
        .and_then(load_ui_preferences)
        .unwrap_or_default();
    apply_font_scale(&dashboard, initial_preferences.font_scale);
    dashboard.set_ui_scale_input(font_scale_label(initial_preferences.font_scale).into());
    dashboard.set_ui_refresh_input(refresh_interval_label(initial_preferences.refresh_ms).into());
    let ui_preferences = Arc::new(Mutex::new(initial_preferences));
    let refresh_ms = Arc::new(AtomicU64::new(initial_preferences.refresh_ms));
    let window_geometry = Arc::new(Mutex::new(initial_window_geometry));
    let stop = Arc::new(AtomicBool::new(false));
    let visible = Arc::new(AtomicBool::new(!minimized));
    {
        let open_dashboard = dashboard.as_weak();
        let page_dashboard = dashboard.as_weak();
        let stop = stop.clone();
        let open_visible = visible.clone();
        let page_visible = visible.clone();
        let open_geometry = window_geometry.clone();
        let page_geometry = window_geometry.clone();
        let hide_dashboard_weak = dashboard.as_weak();
        let hide_visible = visible.clone();
        let hide_geometry = window_geometry.clone();
        let hide_state_home = window_state_home.clone();
        let toggle_dashboard_weak = dashboard.as_weak();
        let toggle_visible = visible.clone();
        let toggle_geometry = window_geometry.clone();
        let toggle_state_home = window_state_home.clone();
        let quit_dashboard = dashboard.as_weak();
        let quit_geometry = window_geometry.clone();
        let quit_state_home = window_state_home.clone();
        tray.on_open(move || {
            if let Some(dashboard) = open_dashboard.upgrade() {
                show_dashboard_window(&dashboard, &open_visible, &open_geometry);
            }
        });
        tray.on_show_page(move |page| {
            if let Some(dashboard) = page_dashboard.upgrade() {
                dashboard.set_page(clamp_dashboard_page(page));
                show_dashboard_window(&dashboard, &page_visible, &page_geometry);
            }
        });
        tray.on_hide_window(move || {
            if let Some(dashboard) = hide_dashboard_weak.upgrade() {
                hide_dashboard_window(
                    &dashboard,
                    &hide_visible,
                    &hide_geometry,
                    hide_state_home.as_deref(),
                );
            }
        });
        tray.on_toggle_window(move || {
            if let Some(dashboard) = toggle_dashboard_weak.upgrade() {
                toggle_dashboard_window(
                    &dashboard,
                    &toggle_visible,
                    &toggle_geometry,
                    toggle_state_home.as_deref(),
                );
            }
        });
        tray.on_quit(move || {
            if let Some(dashboard) = quit_dashboard.upgrade() {
                persist_window_geometry(&dashboard, &quit_geometry, quit_state_home.as_deref());
            }
            stop.store(true, Ordering::Relaxed);
            let _ = slint::quit_event_loop();
        });
    }
    {
        let close_visible = visible.clone();
        let close_dashboard = dashboard.as_weak();
        let close_geometry = window_geometry.clone();
        let close_state_home = window_state_home.clone();
        dashboard.window().on_close_requested(move || {
            if let Some(dashboard) = close_dashboard.upgrade() {
                persist_window_geometry(&dashboard, &close_geometry, close_state_home.as_deref());
            }
            close_visible.store(false, Ordering::Relaxed);
            slint::CloseRequestResponse::HideWindow
        });
    }
    let visibility_timer = slint::Timer::default();
    {
        let weak = dashboard.as_weak();
        let visible = visible.clone();
        visibility_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(250),
            move || {
                if let Some(dashboard) = weak.upgrade() {
                    visible.store(dashboard.window().is_visible(), Ordering::Relaxed);
                }
            },
        );
    }
    let window_state_timer = slint::Timer::default();
    {
        let weak = dashboard.as_weak();
        let geometry = window_geometry.clone();
        let state_home = window_state_home.clone();
        window_state_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(400),
            move || {
                let Some(dashboard) = weak.upgrade() else {
                    return;
                };
                persist_window_geometry(&dashboard, &geometry, state_home.as_deref());
            },
        );
    }
    if minimized {
        let _ = dashboard.hide();
    }
    let _ = tray.show();
    let socket_text = socket
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "No runtime socket".to_owned());
    dashboard.set_socket_text(socket_text.into());
    dashboard.set_control_note("Ready. Commands run in a background thread.".into());
    let preset_weak = dashboard.as_weak();
    dashboard.on_apply_config_preset(move || {
        let Some(dashboard) = preset_weak.upgrade() else {
            return;
        };
        let name = dashboard.get_cfg_preset_input().to_string();
        match fill_config_preset(&dashboard, &name) {
            Ok(note) => {
                dashboard.set_config_editor_note(note.into());
                dashboard.set_config_diff_text(
                    "Preset fields filled; choose Preview changes to compare against the loaded configuration."
                        .into(),
                );
            }
            Err(note) => dashboard.set_config_editor_note(note.into()),
        }
    });
    let latest_config = Arc::new(Mutex::new(None::<ConfigSnapshot>));
    let preview_weak = dashboard.as_weak();
    let preview_config = latest_config.clone();
    dashboard.on_preview_config(move || {
        let Some(dashboard) = preview_weak.upgrade() else {
            return;
        };
        let values = match read_config_editor(&dashboard) {
            Ok(values) => values,
            Err(note) => {
                dashboard.set_config_editor_note(note.into());
                return;
            }
        };
        let snapshot = preview_config.lock().ok().and_then(|value| value.clone());
        let text = match snapshot {
            Some(snapshot) => model::config_diff_text(&snapshot, &values),
            None => "No loaded configuration snapshot available.".to_owned(),
        };
        dashboard.set_config_diff_text(text.into());
    });
    let toast_state = Arc::new(Mutex::new((dashboard.get_control_note().to_string(), 0u8)));
    let toast_timer = slint::Timer::default();
    {
        let weak = dashboard.as_weak();
        let state = toast_state.clone();
        toast_timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(200),
            move || {
                let Some(dashboard) = weak.upgrade() else {
                    return;
                };
                let note = dashboard.get_control_note().to_string();
                let Ok(mut state) = state.lock() else {
                    return;
                };
                if state.0 != note {
                    state.0 = note.clone();
                    if note.is_empty() {
                        state.1 = 0;
                        dashboard.set_toast_show(false);
                    } else {
                        dashboard.set_toast_text(note.into());
                        dashboard.set_toast_tone(toast_tone(&state.0));
                        dashboard.set_toast_show(true);
                        state.1 = 12;
                    }
                } else if state.1 > 0 {
                    state.1 -= 1;
                    if state.1 == 0 {
                        dashboard.set_toast_show(false);
                    }
                }
            },
        );
    }
    let log_filter = Arc::new(Mutex::new(LogFilter::default()));
    let peer_filter = Arc::new(Mutex::new(PeerFilter::default()));
    let netdb_filter = Arc::new(Mutex::new(NetDbFilter {
        kind: "all".to_owned(),
        ..NetDbFilter::default()
    }));

    let spawn_action =
        |socket: Option<PathBuf>,
         weak: slint::Weak<Dashboard>,
         action: fn(&DaemonClient) -> Result<String, String>| {
            thread::spawn(move || {
                let note = match socket {
                    Some(path) => match action(&DaemonClient::new(path)) {
                        Ok(note) => note,
                        Err(error) => format!("Command failed: {error}"),
                    },
                    None => "No runtime socket".to_owned(),
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(dashboard) = weak.upgrade() {
                        dashboard.set_control_note(note.into());
                    }
                });
            });
        };

    let shutdown_weak = dashboard.as_weak();
    let shutdown_socket = socket.clone();
    dashboard.on_shutdown_requested(move || {
        spawn_action(shutdown_socket.clone(), shutdown_weak.clone(), |client| {
            client
                .shutdown()
                .map(|()| "Shutdown requested; daemon is closing.".to_owned())
                .map_err(|error| error.to_string())
        });
    });
    let restart_weak = dashboard.as_weak();
    let restart_socket = socket.clone();
    dashboard.on_restart_requested(move || {
        spawn_action(restart_socket.clone(), restart_weak.clone(), |client| {
            client
                .restart()
                .map(|()| "Restart requested; systemd will relaunch the daemon.".to_owned())
                .map_err(|error| error.to_string())
        });
    });

    let bandwidth_socket = socket.clone();
    let bandwidth_weak = dashboard.as_weak();
    dashboard.on_apply_bandwidth(move || {
        let value = bandwidth_weak
            .upgrade()
            .map(|dashboard| dashboard.get_bandwidth_input().to_string())
            .unwrap_or_default();
        let kbps = match value.trim().parse::<u64>() {
            Ok(kbps) if (1..=1_000_000).contains(&kbps) => kbps,
            _ => {
                if let Some(dashboard) = bandwidth_weak.upgrade() {
                    dashboard.set_bandwidth_note("Enter 1..1000000 KiB/s".into());
                }
                return;
            }
        };
        let weak = bandwidth_weak.clone();
        let path = bandwidth_socket.clone();
        thread::spawn(move || {
            let (note, current, control_note) = match path {
                Some(path) => match DaemonClient::new(path).network_setting(kbps) {
                    Ok(setting) => (
                        "Applied".to_owned(),
                        format!("{} KiB/s", setting.inbound_kbps),
                        format!("Bandwidth limit set to {} KiB/s.", setting.inbound_kbps),
                    ),
                    Err(error) => (
                        format!("Failed: {error}"),
                        String::new(),
                        format!("Bandwidth update failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    String::new(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_bandwidth_note(note.into());
                    dashboard.set_control_note(control_note.into());
                    if !current.is_empty() {
                        dashboard.set_bandwidth_current(current.into());
                    }
                }
            });
        });
    });

    let reseed_weak = dashboard.as_weak();
    let reseed_socket = socket.clone();
    dashboard.on_reseed_import(move || {
        let Some(dashboard) = reseed_weak.upgrade() else {
            return;
        };
        let reseed_path = dashboard.get_reseed_path_input().trim().to_owned();
        if reseed_path.is_empty() {
            dashboard.set_control_note("Enter a daemon-local SU3 file path".into());
            return;
        }
        let weak = reseed_weak.clone();
        let path = reseed_socket.clone();
        thread::spawn(move || {
            let note = match path {
                Some(path) => match DaemonClient::new(path).reseed_import(&reseed_path) {
                    Ok(()) => "Reseed SU3 import requested.".to_owned(),
                    Err(error) => format!("Reseed import failed: {error}"),
                },
                None => "No runtime socket".to_owned(),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_control_note(note.into());
                }
            });
        });
    });

    let reload_weak = dashboard.as_weak();
    let reload_socket = socket.clone();
    dashboard.on_reload_config(move || {
        spawn_action(reload_socket.clone(), reload_weak.clone(), |client| {
            client
                .reload_config()
                .map(|()| "Configuration reload requested.".to_owned())
                .map_err(|error| error.to_string())
        });
    });

    let validate_weak = dashboard.as_weak();
    let validate_socket = socket.clone();
    dashboard.on_validate_config(move || {
        let Some(dashboard) = validate_weak.upgrade() else {
            return;
        };
        let values = match read_config_editor(&dashboard) {
            Ok(values) => values,
            Err(note) => {
                dashboard.set_config_editor_note(note.into());
                return;
            }
        };
        let weak = validate_weak.clone();
        let path = validate_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match path {
                Some(path) => {
                    match DaemonClient::new(path).config_validate(&config_update(&values)) {
                        Ok(result) => (
                            format!(
                                "{}: {} · {}{}",
                                if result.valid { "Valid" } else { "Invalid" },
                                result.message,
                                if result.restart_required {
                                    "restart required"
                                } else {
                                    "live apply"
                                },
                                if result.changed.is_empty() {
                                    String::new()
                                } else {
                                    format!(" · changed: {}", result.changed.join(", "))
                                }
                            ),
                            "Configuration validation completed.".to_owned(),
                        ),
                        Err(error) => (
                            format!("Validation failed: {error}"),
                            format!("Configuration validation failed: {error}"),
                        ),
                    }
                }
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_config_editor_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let apply_weak = dashboard.as_weak();
    let apply_socket = socket.clone();
    dashboard.on_apply_config(move || {
        let Some(dashboard) = apply_weak.upgrade() else {
            return;
        };
        let values = match read_config_editor(&dashboard) {
            Ok(values) => values,
            Err(note) => {
                dashboard.set_config_editor_note(note.into());
                return;
            }
        };
        let weak = apply_weak.clone();
        let path = apply_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match path {
                Some(path) => match DaemonClient::new(path).config_apply(&config_update(&values)) {
                    Ok(()) => (
                        "Apply requested; daemon validates and applies or saves for restart."
                            .to_owned(),
                        "Configuration apply requested.".to_owned(),
                    ),
                    Err(error) => (
                        format!("Apply failed: {error}"),
                        format!("Configuration apply failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_config_editor_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let spawn_tunnel_config_action =
        |socket: Option<PathBuf>,
         weak: slint::Weak<Dashboard>,
         action: &'static str,
         update: TunnelConfigUpdate| {
            thread::spawn(move || {
                let (note, footer) = match socket {
                    Some(path) => {
                        let client = DaemonClient::new(path);
                        let result = match action {
                            "add" => client.tunnel_config_add(&update),
                            "update" => client.tunnel_config_update(&update),
                            _ => client.tunnel_config_remove(&update.name),
                        };
                        match result {
                            Ok(()) => (
                                format!("{action} requested: {}", update.name),
                                format!("Tunnel config {action} requested: {}", update.name),
                            ),
                            Err(error) => (
                                format!("{action} failed: {error}"),
                                format!("Tunnel config {action} failed: {error}"),
                            ),
                        }
                    }
                    None => (
                        "No runtime socket".to_owned(),
                        "No runtime socket".to_owned(),
                    ),
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(dashboard) = weak.upgrade() {
                        dashboard.set_tf_note(note.into());
                        dashboard.set_control_note(footer.into());
                    }
                });
            });
        };
    let tunnel_add_weak = dashboard.as_weak();
    let tunnel_add_socket = socket.clone();
    dashboard.on_tunnel_config_add(move || {
        let Some(dashboard) = tunnel_add_weak.upgrade() else {
            return;
        };
        match parse_tunnel_config_update(&dashboard) {
            Ok(update) => {
                spawn_tunnel_config_action(
                    tunnel_add_socket.clone(),
                    tunnel_add_weak.clone(),
                    "add",
                    update,
                );
            }
            Err(note) => dashboard.set_tf_note(note.into()),
        }
    });
    let tunnel_update_weak = dashboard.as_weak();
    let tunnel_update_socket = socket.clone();
    dashboard.on_tunnel_config_update(move || {
        let Some(dashboard) = tunnel_update_weak.upgrade() else {
            return;
        };
        match parse_tunnel_config_update(&dashboard) {
            Ok(update) => {
                spawn_tunnel_config_action(
                    tunnel_update_socket.clone(),
                    tunnel_update_weak.clone(),
                    "update",
                    update,
                );
            }
            Err(note) => dashboard.set_tf_note(note.into()),
        }
    });
    let tunnel_remove_weak = dashboard.as_weak();
    let tunnel_remove_socket = socket.clone();
    dashboard.on_tunnel_config_remove(move || {
        let Some(dashboard) = tunnel_remove_weak.upgrade() else {
            return;
        };
        let name = dashboard.get_tf_name_input().trim().to_owned();
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        {
            dashboard.set_tf_note(
                "Section name must be 1..128 characters of letters, digits, . _ -".into(),
            );
            return;
        }
        let placeholder = TunnelConfigUpdate {
            name,
            kind: "client".into(),
            address: String::new(),
            listen_port: 0,
            endpoint: String::new(),
            endpoint_port: 0,
            keys: String::new(),
            accesslist: Vec::new(),
            inbound_length: 0,
            outbound_length: 0,
            inbound_quantity: 0,
            outbound_quantity: 0,
            profile: 0,
            max_window: 0,
            close_idle_ms: 0,
            new_dest_on_resume: false,
            extra: String::new(),
        };
        spawn_tunnel_config_action(
            tunnel_remove_socket.clone(),
            tunnel_remove_weak.clone(),
            "remove",
            placeholder,
        );
    });

    let geoip_load_weak = dashboard.as_weak();
    let geoip_load_socket = socket.clone();
    dashboard.on_geoip_load(move || {
        let Some(dashboard) = geoip_load_weak.upgrade() else {
            return;
        };
        let path = dashboard.get_geoip_path_input().trim().to_owned();
        if !path.starts_with('/')
            || path.len() > 1024
            || !path.is_ascii()
            || path.bytes().any(|byte| byte.is_ascii_control())
        {
            dashboard.set_control_cert_note(
                "GeoIP directory must be an absolute daemon-local path".into(),
            );
            return;
        }
        let weak = geoip_load_weak.clone();
        let target = geoip_load_socket.clone();
        let path = path.clone();
        thread::spawn(move || {
            let (note, footer) = match target {
                Some(socket_path) => match DaemonClient::new(socket_path).geoip_load(&path) {
                    Ok(()) => (
                        "GeoIP locate requested.".to_owned(),
                        "Offline GeoIP dataset load requested.".to_owned(),
                    ),
                    Err(error) => (
                        format!("GeoIP load failed: {error}"),
                        format!("Offline GeoIP dataset load failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_control_cert_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });
    let geoip_clear_weak = dashboard.as_weak();
    let geoip_clear_socket = socket.clone();
    dashboard.on_geoip_clear(move || {
        let weak = geoip_clear_weak.clone();
        let target = geoip_clear_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match target {
                Some(path) => match DaemonClient::new(path).geoip_clear() {
                    Ok(()) => (
                        "GeoIP clear requested.".to_owned(),
                        "Offline GeoIP dataset clear requested.".to_owned(),
                    ),
                    Err(error) => (
                        format!("GeoIP clear failed: {error}"),
                        format!("Offline GeoIP dataset clear failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_control_cert_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let apply_peer_filter_weak = dashboard.as_weak();
    let apply_peer_filter_state = peer_filter.clone();
    dashboard.on_apply_peer_filter(move || {
        let Some(dashboard) = apply_peer_filter_weak.upgrade() else {
            return;
        };
        let query = dashboard.get_peer_search_input().trim().to_owned();
        let transport = dashboard.get_peer_transport_input().trim().to_owned();
        if !transport.is_empty()
            && !matches!(transport.to_ascii_lowercase().as_str(), "ntcp2" | "ssu2")
        {
            dashboard.set_peer_note("Transport filter must be ntcp2 or ssu2".into());
            return;
        }
        if let Ok(mut filter) = apply_peer_filter_state.lock() {
            filter.query = query;
            filter.transport = transport;
            filter.version = filter.version.wrapping_add(1);
        }
        dashboard.set_peer_note("Peer filter updated.".into());
        dashboard.set_control_note("Peer filter updated.".into());
    });

    let clear_peer_filter_weak = dashboard.as_weak();
    let clear_peer_filter_state = peer_filter.clone();
    dashboard.on_clear_peer_filter(move || {
        let Some(dashboard) = clear_peer_filter_weak.upgrade() else {
            return;
        };
        dashboard.set_peer_search_input("".into());
        dashboard.set_peer_transport_input("".into());
        if let Ok(mut filter) = clear_peer_filter_state.lock() {
            filter.query.clear();
            filter.transport.clear();
            filter.version = filter.version.wrapping_add(1);
        }
        dashboard.set_peer_note(
            "Filter by endpoint/router/country/version, or enter a full 64-hex router hash for peer actions."
                .into(),
        );
        dashboard.set_control_note("Peer filter cleared.".into());
    });

    let apply_netdb_filter_weak = dashboard.as_weak();
    let apply_netdb_filter_state = netdb_filter.clone();
    dashboard.on_apply_netdb_filter(move || {
        let Some(dashboard) = apply_netdb_filter_weak.upgrade() else {
            return;
        };
        let query = dashboard.get_netdb_search_input().trim().to_owned();
        let kind = dashboard.get_netdb_kind_input().trim().to_ascii_lowercase();
        if !matches!(kind.as_str(), "all" | "floodfill" | "router" | "connected") {
            dashboard.set_control_note("NetDb filter type is invalid.".into());
            return;
        }
        if let Ok(mut filter) = apply_netdb_filter_state.lock() {
            filter.query = query;
            filter.kind = kind;
            filter.page = 0;
            filter.version = filter.version.wrapping_add(1);
        }
        dashboard.set_netdb_page(0);
        dashboard.set_control_note("NetDb filter updated.".into());
    });
    let clear_netdb_filter_weak = dashboard.as_weak();
    let clear_netdb_filter_state = netdb_filter.clone();
    dashboard.on_clear_netdb_filter(move || {
        let Some(dashboard) = clear_netdb_filter_weak.upgrade() else {
            return;
        };
        dashboard.set_netdb_search_input("".into());
        dashboard.set_netdb_kind_input("all".into());
        dashboard.set_netdb_page(0);
        if let Ok(mut filter) = clear_netdb_filter_state.lock() {
            filter.query.clear();
            filter.kind = "all".to_owned();
            filter.page = 0;
            filter.version = filter.version.wrapping_add(1);
        }
        dashboard.set_control_note("NetDb filter cleared.".into());
    });
    let refresh_netdb_weak = dashboard.as_weak();
    let refresh_netdb_state = netdb_filter.clone();
    dashboard.on_netdb_refresh(move || {
        let Some(dashboard) = refresh_netdb_weak.upgrade() else {
            return;
        };
        if let Ok(mut filter) = refresh_netdb_state.lock() {
            filter.version = filter.version.wrapping_add(1);
        }
        dashboard.set_control_note("Refreshing NetDb router list…".into());
    });
    let prev_netdb_weak = dashboard.as_weak();
    let prev_netdb_state = netdb_filter.clone();
    dashboard.on_netdb_prev(move || {
        let Some(dashboard) = prev_netdb_weak.upgrade() else {
            return;
        };
        let current = dashboard.get_netdb_page();
        if current <= 0 {
            return;
        }
        let next = current - 1;
        dashboard.set_netdb_page(next);
        if let Ok(mut filter) = prev_netdb_state.lock() {
            filter.page = u64::try_from(next).unwrap_or(0);
            filter.version = filter.version.wrapping_add(1);
        }
    });
    let next_netdb_weak = dashboard.as_weak();
    let next_netdb_state = netdb_filter.clone();
    dashboard.on_netdb_next(move || {
        let Some(dashboard) = next_netdb_weak.upgrade() else {
            return;
        };
        let current = dashboard.get_netdb_page();
        let pages = dashboard.get_netdb_page_count().max(1);
        if current + 1 >= pages {
            return;
        }
        let next = current + 1;
        dashboard.set_netdb_page(next);
        if let Ok(mut filter) = next_netdb_state.lock() {
            filter.page = u64::try_from(next).unwrap_or(0);
            filter.version = filter.version.wrapping_add(1);
        }
    });

    let spawn_peer_action =
        |socket: Option<PathBuf>,
         weak: slint::Weak<Dashboard>,
         action: fn(&DaemonClient, &str) -> Result<(), ghosts_i2p_client::daemon_client::Error>,
         verb: &'static str| {
            let Some(dashboard) = weak.upgrade() else {
                return;
            };
            let router = dashboard.get_peer_router_input().trim().to_owned();
            if router.len() != 64 || !router.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                dashboard.set_peer_note("Enter a full 64-character hex router hash".into());
                dashboard.set_control_note("Peer action needs a full 64-hex router hash".into());
                return;
            }
            thread::spawn(move || {
                let (note, footer) = match socket {
                    Some(path) => match action(&DaemonClient::new(path), &router) {
                        Ok(()) => (
                            format!("{verb} requested: {}", &router[..12]),
                            format!("Peer {verb} requested: {}", &router[..12]),
                        ),
                        Err(error) => (
                            format!("{verb} failed: {error}"),
                            format!("Peer {verb} failed: {error}"),
                        ),
                    },
                    None => (
                        "No runtime socket".to_owned(),
                        "No runtime socket".to_owned(),
                    ),
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(dashboard) = weak.upgrade() {
                        dashboard.set_peer_note(note.into());
                        dashboard.set_control_note(footer.into());
                    }
                });
            });
        };

    let disconnect_peer_weak = dashboard.as_weak();
    let disconnect_peer_socket = socket.clone();
    dashboard.on_disconnect_peer(move || {
        spawn_peer_action(
            disconnect_peer_socket.clone(),
            disconnect_peer_weak.clone(),
            |client, router| client.disconnect_peer(router),
            "disconnect",
        );
    });
    let connect_peer_weak = dashboard.as_weak();
    let connect_peer_socket = socket.clone();
    dashboard.on_connect_peer(move || {
        spawn_peer_action(
            connect_peer_socket.clone(),
            connect_peer_weak.clone(),
            |client, router| client.connect_peer(router),
            "connect",
        );
    });
    let reconnect_peer_weak = dashboard.as_weak();
    let reconnect_peer_socket = socket.clone();
    dashboard.on_reconnect_peer(move || {
        spawn_peer_action(
            reconnect_peer_socket.clone(),
            reconnect_peer_weak.clone(),
            |client, router| client.reconnect_peer(router),
            "reconnect",
        );
    });

    let lookup_peer_weak = dashboard.as_weak();
    let lookup_peer_socket = socket.clone();
    dashboard.on_lookup_peer(move || {
        spawn_peer_action(
            lookup_peer_socket.clone(),
            lookup_peer_weak.clone(),
            |client, router| client.lookup_router(router),
            "lookup",
        );
    });

    let apply_log_filter_weak = dashboard.as_weak();
    let apply_log_filter_state = log_filter.clone();
    dashboard.on_apply_log_filter(move || {
        let Some(dashboard) = apply_log_filter_weak.upgrade() else {
            return;
        };
        let level = dashboard.get_log_level_input().trim().to_owned();
        let source = dashboard.get_log_source_input().trim().to_owned();
        let query = dashboard.get_log_search_input().trim().to_owned();
        if let Ok(mut filter) = apply_log_filter_state.lock() {
            filter.level = level;
            filter.source = source;
            filter.query = query;
            filter.version = filter.version.wrapping_add(1);
        }
        dashboard.set_control_note("Log filter updated.".into());
    });

    let clear_log_filter_weak = dashboard.as_weak();
    let clear_log_filter_state = log_filter.clone();
    dashboard.on_clear_log_filter(move || {
        let Some(dashboard) = clear_log_filter_weak.upgrade() else {
            return;
        };
        dashboard.set_log_level_input("".into());
        dashboard.set_log_source_input("".into());
        dashboard.set_log_search_input("".into());
        if let Ok(mut filter) = clear_log_filter_state.lock() {
            filter.level.clear();
            filter.source.clear();
            filter.query.clear();
            filter.version = filter.version.wrapping_add(1);
        }
        dashboard.set_control_note("Log filter cleared.".into());
    });

    let toggle_log_pause_weak = dashboard.as_weak();
    let toggle_log_pause_state = log_filter.clone();
    dashboard.on_toggle_log_pause(move || {
        let Some(dashboard) = toggle_log_pause_weak.upgrade() else {
            return;
        };
        let paused = toggle_log_pause_state
            .lock()
            .map(|mut filter| {
                filter.paused = !filter.paused;
                filter.paused
            })
            .unwrap_or(false);
        dashboard.set_logs_paused(paused);
        if paused {
            dashboard.set_logs_note("Log polling paused; cached entries remain filtered.".into());
            dashboard.set_control_note("Log polling paused.".into());
        } else {
            dashboard.set_logs_note("Log polling resumed.".into());
            dashboard.set_control_note("Log polling resumed.".into());
        }
    });

    let save_diagnostics_weak = dashboard.as_weak();
    let save_diagnostics_socket = socket.clone();
    dashboard.on_save_diagnostics(move || {
        let weak = save_diagnostics_weak.clone();
        let path = save_diagnostics_socket.clone();
        thread::spawn(move || {
            let result = diagnostics_state_home()
                .and_then(|home| save_diagnostics_file(path.as_deref(), &home));
            let (note, footer) = match result {
                Ok(saved) => (
                    format!("Saved {}", saved.display()),
                    format!("Diagnostics saved: {}", saved.display()),
                ),
                Err(error) => (
                    format!("Save failed: {error}"),
                    format!("Diagnostics save failed: {error}"),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_logs_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let rebuild_tunnels_weak = dashboard.as_weak();
    let rebuild_tunnels_socket = socket.clone();
    dashboard.on_rebuild_tunnels(move || {
        let weak = rebuild_tunnels_weak.clone();
        let path = rebuild_tunnels_socket.clone();
        thread::spawn(move || {
            let note = match path {
                Some(path) => match DaemonClient::new(path).rebuild_tunnels() {
                    Ok(()) => "Tunnel pool rebuild requested.".to_owned(),
                    Err(error) => format!("Tunnel rebuild failed: {error}"),
                },
                None => "No runtime socket".to_owned(),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_control_note(note.into());
                }
            });
        });
    });

    let stop_service_weak = dashboard.as_weak();
    let stop_service_socket = socket.clone();
    dashboard.on_stop_service(move || {
        let Some(dashboard) = stop_service_weak.upgrade() else {
            return;
        };
        let kind = dashboard.get_service_kind_input().to_string();
        let name = dashboard.get_service_name_input().to_string();
        let weak = stop_service_weak.clone();
        let path = stop_service_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match path {
                Some(path) => match DaemonClient::new(path).stop_service(&kind, &name) {
                    Ok(()) => (
                        format!("Stop requested: {} {}", kind, name),
                        format!("Service stop requested: {kind} {name}"),
                    ),
                    Err(error) => (
                        format!("Stop failed: {error}"),
                        format!("Service stop failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_service_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let start_service_weak = dashboard.as_weak();
    let start_service_socket = socket.clone();
    dashboard.on_start_service(move || {
        let Some(dashboard) = start_service_weak.upgrade() else {
            return;
        };
        let kind = dashboard.get_service_kind_input().to_string();
        let name = dashboard.get_service_name_input().to_string();
        let weak = start_service_weak.clone();
        let path = start_service_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match path {
                Some(path) => match DaemonClient::new(path).start_service(&kind, &name) {
                    Ok(()) => (
                        format!("Start requested: {} {}", kind, name),
                        format!("Service start requested: {kind} {name}"),
                    ),
                    Err(error) => (
                        format!("Start failed: {error}"),
                        format!("Service start failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_service_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let update_service_weak = dashboard.as_weak();
    let update_service_socket = socket.clone();
    dashboard.on_update_service(move || {
        let Some(dashboard) = update_service_weak.upgrade() else {
            return;
        };
        let kind = dashboard.get_service_kind_input().to_string();
        let name = dashboard.get_service_name_input().to_string();
        let listen = dashboard.get_service_listen_input().to_string();
        let target = dashboard.get_service_target_input().to_string();
        let port_text = dashboard.get_service_port_input().to_string();
        let port = if port_text.trim().is_empty() {
            0
        } else {
            match port_text.trim().parse::<u16>() {
                Ok(port) => port,
                Err(_) => {
                    dashboard.set_service_note("Invalid port number".into());
                    return;
                }
            }
        };
        let max_connections =
            match parse_service_max_connections(&dashboard.get_service_max_connections_input()) {
                Ok(value) => value,
                Err(note) => {
                    dashboard.set_service_note(note.into());
                    return;
                }
            };
        let allowed_peers =
            match parse_service_allowed_peers(&dashboard.get_service_allowed_peers_input()) {
                Ok(value) => value,
                Err(note) => {
                    dashboard.set_service_note(note.into());
                    return;
                }
            };
        let local_destination =
            match parse_service_local_destination(&dashboard.get_service_local_destination_input())
            {
                Ok(value) => value,
                Err(note) => {
                    dashboard.set_service_note(note.into());
                    return;
                }
            };
        let weak = update_service_weak.clone();
        let path = update_service_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match path {
                Some(path) => match DaemonClient::new(path).update_service(
                    &kind,
                    &name,
                    &listen,
                    &target,
                    port,
                    max_connections,
                    &allowed_peers,
                    &local_destination,
                ) {
                    Ok(()) => (
                        format!("Update requested: {} {}", kind, name),
                        format!("Service update requested: {kind} {name}"),
                    ),
                    Err(error) => (
                        format!("Update failed: {error}"),
                        format!("Service update failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_service_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let create_destination_weak = dashboard.as_weak();
    let create_destination_socket = socket.clone();
    dashboard.on_create_destination(move || {
        let weak = create_destination_weak.clone();
        let path = create_destination_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match path {
                Some(path) => match DaemonClient::new(path).create_destination() {
                    Ok(()) => (
                        "Create destination requested.".to_owned(),
                        "Destination create requested.".to_owned(),
                    ),
                    Err(error) => (
                        format!("Create failed: {error}"),
                        format!("Destination create failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_destination_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let publish_destination_weak = dashboard.as_weak();
    let publish_destination_socket = socket.clone();
    dashboard.on_publish_destination(move || {
        let Some(dashboard) = publish_destination_weak.upgrade() else {
            return;
        };
        let destination = dashboard.get_destination_input().to_string();
        if destination.trim().is_empty() {
            dashboard.set_destination_note("Enter a destination alias or b32 address".into());
            return;
        }
        let weak = publish_destination_weak.clone();
        let path = publish_destination_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match path {
                Some(path) => match DaemonClient::new(path).publish_destination(&destination) {
                    Ok(()) => (
                        format!("Publish requested: {destination}"),
                        format!("LeaseSet publish requested: {destination}"),
                    ),
                    Err(error) => (
                        format!("Publish failed: {error}"),
                        format!("Destination publish failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_destination_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let withdraw_destination_weak = dashboard.as_weak();
    let withdraw_destination_socket = socket.clone();
    dashboard.on_withdraw_destination(move || {
        let Some(dashboard) = withdraw_destination_weak.upgrade() else {
            return;
        };
        let destination = dashboard.get_destination_input().to_string();
        if destination.trim().is_empty() {
            dashboard.set_destination_note("Enter a destination alias or b32 address".into());
            return;
        }
        let weak = withdraw_destination_weak.clone();
        let path = withdraw_destination_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match path {
                Some(path) => match DaemonClient::new(path).withdraw_destination(&destination) {
                    Ok(()) => (
                        format!("Withdraw requested: {destination}"),
                        format!("LeaseSet withdraw requested: {destination}"),
                    ),
                    Err(error) => (
                        format!("Withdraw failed: {error}"),
                        format!("Destination withdraw failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_destination_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let import_destination_weak = dashboard.as_weak();
    let import_destination_socket = socket.clone();
    dashboard.on_import_destination(move || {
        let Some(dashboard) = import_destination_weak.upgrade() else {
            return;
        };
        let path_text = dashboard.get_destination_import_path().to_string();
        if path_text.trim().is_empty() {
            dashboard.set_destination_note("Enter an explicit daemon-local key file path".into());
            return;
        }
        let weak = import_destination_weak.clone();
        let path = import_destination_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match path {
                Some(path) => match DaemonClient::new(path).import_destination(path_text.trim()) {
                    Ok(()) => (
                        "Import requested; daemon validates the key file.".to_owned(),
                        "Destination import requested.".to_owned(),
                    ),
                    Err(error) => (
                        format!("Import failed: {error}"),
                        format!("Destination import failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_destination_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let remove_destination_weak = dashboard.as_weak();
    let remove_destination_socket = socket.clone();
    dashboard.on_remove_destination(move || {
        let Some(dashboard) = remove_destination_weak.upgrade() else {
            return;
        };
        let destination = dashboard.get_destination_input().to_string();
        if destination.trim().is_empty() {
            dashboard.set_destination_note("Enter a destination alias or b32 address".into());
            return;
        }
        let weak = remove_destination_weak.clone();
        let path = remove_destination_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match path {
                Some(path) => match DaemonClient::new(path).remove_destination(&destination) {
                    Ok(()) => (
                        format!("Remove requested: {destination}"),
                        format!("Destination remove requested: {destination}"),
                    ),
                    Err(error) => (
                        format!("Remove failed: {error}"),
                        format!("Destination remove failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_destination_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let add_service_weak = dashboard.as_weak();
    let add_service_socket = socket.clone();
    dashboard.on_add_service(move || {
        let Some(dashboard) = add_service_weak.upgrade() else {
            return;
        };
        let kind = dashboard.get_service_kind_input().to_string();
        let name = dashboard.get_service_name_input().to_string();
        let listen = dashboard.get_service_listen_input().to_string();
        let target = dashboard.get_service_target_input().to_string();
        let port_text = dashboard.get_service_port_input().to_string();
        let port = if port_text.trim().is_empty() {
            0
        } else {
            match port_text.trim().parse::<u16>() {
                Ok(port) => port,
                Err(_) => {
                    dashboard.set_service_note("Invalid port number".into());
                    return;
                }
            }
        };
        let max_connections =
            match parse_service_max_connections(&dashboard.get_service_max_connections_input()) {
                Ok(value) => value,
                Err(note) => {
                    dashboard.set_service_note(note.into());
                    return;
                }
            };
        let allowed_peers =
            match parse_service_allowed_peers(&dashboard.get_service_allowed_peers_input()) {
                Ok(value) => value,
                Err(note) => {
                    dashboard.set_service_note(note.into());
                    return;
                }
            };
        let local_destination =
            match parse_service_local_destination(&dashboard.get_service_local_destination_input())
            {
                Ok(value) => value,
                Err(note) => {
                    dashboard.set_service_note(note.into());
                    return;
                }
            };
        let weak = add_service_weak.clone();
        let path = add_service_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match path {
                Some(path) => match DaemonClient::new(path).add_service(
                    &kind,
                    &name,
                    &listen,
                    &target,
                    port,
                    max_connections,
                    &allowed_peers,
                    &local_destination,
                ) {
                    Ok(()) => (
                        format!("Add requested: {} on {}", kind, listen),
                        format!("Service add requested: {kind}"),
                    ),
                    Err(error) => (
                        format!("Add failed: {error}"),
                        format!("Service add failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_service_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let remove_service_weak = dashboard.as_weak();
    let remove_service_socket = socket.clone();
    dashboard.on_remove_service(move || {
        let Some(dashboard) = remove_service_weak.upgrade() else {
            return;
        };
        let kind = dashboard.get_service_kind_input().to_string();
        let name = dashboard.get_service_name_input().to_string();
        let weak = remove_service_weak.clone();
        let path = remove_service_socket.clone();
        thread::spawn(move || {
            let (note, footer) = match path {
                Some(path) => match DaemonClient::new(path).remove_service(&kind, &name) {
                    Ok(()) => (
                        format!("Remove requested: {} {}", kind, name),
                        format!("Service remove requested: {kind} {name}"),
                    ),
                    Err(error) => (
                        format!("Remove failed: {error}"),
                        format!("Service remove failed: {error}"),
                    ),
                },
                None => (
                    "No runtime socket".to_owned(),
                    "No runtime socket".to_owned(),
                ),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_service_note(note.into());
                    dashboard.set_control_note(footer.into());
                }
            });
        });
    });

    let scale_weak = dashboard.as_weak();
    let scale_preferences = ui_preferences.clone();
    let scale_state_home = window_state_home.clone();
    dashboard.on_ui_scale_changed(move |value| {
        let Some(dashboard) = scale_weak.upgrade() else {
            return;
        };
        let Some(scale) = parse_font_scale(value.as_str()) else {
            return;
        };
        apply_font_scale(&dashboard, scale);
        dashboard.set_ui_scale_input(font_scale_label(scale).into());
        if let Ok(mut preferences) = scale_preferences.lock() {
            preferences.font_scale = scale;
            if let Some(home) = scale_state_home.as_deref()
                && let Err(error) = save_ui_preferences(home, *preferences)
            {
                dashboard
                    .set_control_note(format!("UI scale applied but not saved: {error}").into());
                return;
            }
        }
        dashboard.set_control_note("Text size updated.".into());
    });
    let refresh_weak = dashboard.as_weak();
    let refresh_preferences = ui_preferences.clone();
    let refresh_state_home = window_state_home.clone();
    let refresh_atomic = refresh_ms.clone();
    dashboard.on_ui_refresh_changed(move |value| {
        let Some(dashboard) = refresh_weak.upgrade() else {
            return;
        };
        let Some(ms) = parse_refresh_interval(value.as_str()) else {
            return;
        };
        refresh_atomic.store(ms, Ordering::Relaxed);
        dashboard.set_ui_refresh_input(refresh_interval_label(ms).into());
        if let Ok(mut preferences) = refresh_preferences.lock() {
            preferences.refresh_ms = ms;
            if let Some(home) = refresh_state_home.as_deref()
                && let Err(error) = save_ui_preferences(home, *preferences)
            {
                dashboard
                    .set_control_note(format!("UI refresh updated but not saved: {error}").into());
                return;
            }
        }
        dashboard.set_control_note(
            format!("UI refresh interval set to {}.", refresh_interval_label(ms)).into(),
        );
    });

    let weak = dashboard.as_weak();
    let stop_worker = stop.clone();
    let worker_filter = log_filter.clone();
    let worker_peer_filter = peer_filter.clone();
    let worker_netdb_filter = netdb_filter.clone();
    let worker_visible = visible.clone();
    let worker_latest_config = latest_config.clone();
    let worker_refresh_ms = refresh_ms.clone();
    let client = socket.map(DaemonClient::new);
    thread::spawn(move || {
        let mut revision = None;
        let mut model = DashboardModel::default();
        let mut was_live = None;
        let mut pending_init_editor = false;
        let mut needs_publish = true;
        let mut last_poll = Instant::now() - Duration::from_secs(5);
        let mut last_log_poll = Instant::now() - Duration::from_secs(5);
        let mut last_filter_version = 0u64;
        let mut last_peer_filter_version = 0u64;
        let mut last_netdb_version = u64::MAX;
        let mut last_netdb_poll = Instant::now() - Duration::from_secs(5);
        let mut logs_dirty = true;
        let mut logs_were_paused = false;
        let mut offline_backoff_ms = 200u64;
        let mut last_visible = worker_visible.load(Ordering::Relaxed);
        while !stop_worker.load(Ordering::Relaxed) {
            let visible_now = worker_visible.load(Ordering::Relaxed);
            if visible_now && !last_visible {
                needs_publish = true;
            }
            last_visible = visible_now;
            let (peer_query, peer_transport, peer_filter_version) =
                current_peer_filter(&worker_peer_filter);
            if peer_filter_version != last_peer_filter_version {
                last_peer_filter_version = peer_filter_version;
                needs_publish = true;
            }
            let (netdb_query, netdb_kind, netdb_page, netdb_version) =
                current_netdb_filter(&worker_netdb_filter);
            if netdb_version != last_netdb_version {
                needs_publish = true;
            }
            let paused_now = logs_paused(&worker_filter);
            if !paused_now && logs_were_paused {
                last_log_poll = Instant::now() - Duration::from_secs(2);
            }
            logs_were_paused = paused_now;
            let interval = Duration::from_millis(worker_poll_interval_ms(
                visible_now,
                was_live,
                offline_backoff_ms,
                worker_refresh_ms.load(Ordering::Relaxed),
            ));
            let should_poll = last_poll.elapsed() >= interval;
            let should_publish = visible_now && needs_publish;
            if should_poll || should_publish {
                if should_poll {
                    last_poll = Instant::now();
                    let polled = match &client {
                        Some(client) => match client.state_snapshot(revision) {
                            Ok(Some(snapshot)) => {
                                revision = Some(snapshot.revision);
                                model.apply_snapshot(snapshot);
                                if let Ok(mut latest) = worker_latest_config.lock() {
                                    *latest = model.config().cloned();
                                }
                                Some(Some(true))
                            }
                            Ok(None) => None,
                            Err(_) => {
                                revision = None;
                                model.set_offline();
                                if let Ok(mut latest) = worker_latest_config.lock() {
                                    *latest = None;
                                }
                                Some(Some(false))
                            }
                        },
                        None => {
                            model.set_offline();
                            if let Ok(mut latest) = worker_latest_config.lock() {
                                *latest = None;
                            }
                            Some(Some(false))
                        }
                    };
                    if let Some(Some(is_live)) = polled {
                        if was_live != Some(is_live) {
                            pending_init_editor = is_live;
                            needs_publish = true;
                        } else if is_live {
                            needs_publish = true;
                        }
                        was_live = Some(is_live);
                        if is_live {
                            offline_backoff_ms = 200;
                        } else if visible_now {
                            offline_backoff_ms = next_reconnect_backoff(offline_backoff_ms, 5_000);
                        }
                    }
                    if visible_now
                        && was_live == Some(true)
                        && !paused_now
                        && last_log_poll.elapsed() >= Duration::from_secs(1)
                    {
                        last_log_poll = Instant::now();
                        if let Some(client) = &client
                            && let Ok(logs) = client.logs_tail(64, None)
                        {
                            model.apply_logs(logs);
                            logs_dirty = true;
                        }
                    }
                }
                if visible_now
                    && was_live == Some(true)
                    && (netdb_version != last_netdb_version
                        || last_netdb_poll.elapsed() >= Duration::from_secs(2))
                {
                    last_netdb_version = netdb_version;
                    last_netdb_poll = Instant::now();
                    if let Some(client) = &client {
                        match client.netdb_routers(
                            &netdb_query,
                            &netdb_kind,
                            netdb_page.saturating_mul(NETDB_PAGE_SIZE),
                            NETDB_PAGE_SIZE,
                        ) {
                            Ok(page) => model.apply_netdb_page(page),
                            Err(_) => model.clear_netdb_page(),
                        }
                        needs_publish = true;
                    }
                }
                if visible_now && needs_publish {
                    let view = if was_live == Some(true) {
                        let (level, source, query) = current_log_filter(&worker_filter);
                        ViewData::from_model(&model, &peer_query, &peer_transport).map(
                            |mut view| {
                                view.logs = model.logs_text_filtered(&level, &source, &query);
                                view.log_rows =
                                    model.logs_table_rows_filtered(&level, &source, &query);
                                view
                            },
                        )
                    } else {
                        None
                    };
                    let published = if was_live == Some(true) {
                        String::new()
                    } else {
                        match &client {
                            Some(client) => match client.router_info() {
                                Ok(info) => format!("{} · {}", info.status, info.version),
                                Err(_) => "Daemon unavailable".to_owned(),
                            },
                            None => "No runtime socket".to_owned(),
                        }
                    };
                    let init_editor = pending_init_editor;
                    pending_init_editor = false;
                    needs_publish = false;
                    let weak = weak.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(dashboard) = weak.upgrade() {
                            if let Some(view) = view {
                                publish(&dashboard, view, init_editor);
                            } else {
                                publish(&dashboard, ViewData::offline(published), false);
                            }
                        }
                    });
                }
            }
            let (filter_level, filter_source, filter_query, filter_version) = worker_filter
                .lock()
                .map(|value| {
                    (
                        value.level.clone(),
                        value.source.clone(),
                        value.query.clone(),
                        value.version,
                    )
                })
                .unwrap_or_default();
            if visible_now
                && was_live == Some(true)
                && (filter_version != last_filter_version || logs_dirty)
            {
                last_filter_version = filter_version;
                logs_dirty = false;
                let text = model.logs_text_filtered(&filter_level, &filter_source, &filter_query);
                let rows =
                    model.logs_table_rows_filtered(&filter_level, &filter_source, &filter_query);
                let weak = weak.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(dashboard) = weak.upgrade() {
                        dashboard.set_logs_text(text.into());
                        dashboard.set_log_rows(table_model(rows));
                    }
                });
            }
            let sleep_chunks = if visible_now { 1 } else { 10 };
            for _ in 0..sleep_chunks {
                if stop_worker.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        }
    });

    let _ = slint::run_event_loop();
    stop.store(true, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        os::unix::net::UnixListener,
    };

    #[test]
    fn toast_tone_classifies_feedback() {
        assert_eq!(toast_tone(""), 0);
        assert_eq!(toast_tone("Command succeeded."), 1);
        assert_eq!(toast_tone("Apply failed: no runtime socket"), 2);
        assert_eq!(toast_tone("Validation rejected"), 2);
    }

    #[test]
    fn save_diagnostics_file_queries_daemon_and_writes_private_report() {
        use std::os::unix::fs::PermissionsExt;
        let nonce = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "ghosts-i2p-ui-main-diag-{}-{nonce}",
            std::process::id()
        ));
        let socket = base.join("control.sock");
        let state_home = base.join("state");
        std::fs::create_dir_all(&base).unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut input = String::new();
                stream.read_to_string(&mut input).unwrap();
                if input.contains("RouterInfo") {
                    stream
                        .write_all(
                            br#"{"id":1,"result":{"Version":"0.1.0-dev","Status":"live","Uptime":42},"error":null}"#,
                        )
                        .unwrap();
                } else if input.contains("StateSnapshot") {
                    stream
                        .write_all(
                            br#"{"id":8,"result":{"Revision":9,"Router":{"Version":"0.1.0-dev","Status":"live","Uptime":42,"Network":2,"DescriptorBytes":300},"Stats":{"Peers":1,"NtcpConnections":1,"OutboundTunnels":1,"OutboundTunnelPending":0,"InboundTunnels":1,"InboundTunnelPending":0,"NetDbRouters":9,"Streams":1,"ClientConnections":1,"ClientListeners":1,"Socks":true,"HttpProxy":false,"Sam":false,"I2cp":false,"TcpClientForwards":0,"TcpServerForwards":0,"UdpForwarders":0,"AddressBookEntries":2,"Ssu2":true,"BandwidthKbps":128},"Config":{"BandwidthKbps":128,"LogLevel":"info","Share":50,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"ConfigPathConfigured":true,"ReloadRequested":false,"LastReload":null},"DestinationList":[{"address":"site.i2p","aliases":["site.i2p"],"leasesets":[],"streams":[]}],"TunnelEntries":[],"PeerList":[{"router":"aa","transport":"ssu2","endpoint":"8.8.8.8:4567","country":"US","countryName":"United States"}],"ServiceList":[],"TunnelList":{"Outbound":1,"OutboundPending":0,"Inbound":1,"InboundPending":0},"Logs":[],"LogsDropped":0},"error":null}"#,
                        )
                        .unwrap();
                } else {
                    assert!(input.contains("LogsTail"));
                    stream
                        .write_all(
                            br#"{"id":10,"result":{"Logs":[{"time":42,"level":"info","source":"router","message":"live runtime started"}],"Dropped":0,"Revision":9},"error":null}"#,
                        )
                        .unwrap();
                }
            }
        });
        let path = save_diagnostics_file(Some(&socket), &state_home).unwrap();
        server.join().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("[router]"), "{text}");
        assert!(text.contains("daemon_version=0.1.0-dev"), "{text}");
        assert!(text.contains("site.i2p"), "{text}");
        assert!(text.contains("live runtime started"), "{text}");
        assert!(text.contains("redacted"), "{text}");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(save_diagnostics_file(None, &state_home).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }

    fn slint_sources() -> (std::path::PathBuf, Vec<(std::path::PathBuf, String)>) {
        fn collect(dir: &Path, output: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    collect(&path, output);
                } else if path.extension().and_then(|value| value.to_str()) == Some("slint") {
                    output.push(path);
                }
            }
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui");
        let mut paths = Vec::new();
        collect(&root, &mut paths);
        paths.sort();
        let files = paths
            .into_iter()
            .map(|path| {
                let text = std::fs::read_to_string(&path).unwrap();
                (path, text)
            })
            .collect();
        (root, files)
    }

    #[test]
    fn slint_sources_are_modular_and_commented() {
        let (root, files) = slint_sources();
        let relative = |path: &Path| {
            path.strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        };
        let names = files
            .iter()
            .map(|(path, _)| relative(path))
            .collect::<Vec<_>>();
        for expected in [
            "dashboard.slint",
            "theme.slint",
            "tray.slint",
            "components/foundation.slint",
            "components/controls.slint",
            "components/display.slint",
            "components/tables.slint",
            "pages/dashboard-page.slint",
            "pages/network-page.slint",
            "pages/netdb-page.slint",
            "pages/tunnels-page.slint",
            "pages/destinations-page.slint",
            "pages/services-page.slint",
            "pages/logs-page.slint",
            "pages/settings-page.slint",
            "pages/settings/appearance-card.slint",
            "pages/settings/settings-index-item.slint",
            "pages/settings/config-editor-card.slint",
            "pages/settings/persistence-transit-card.slint",
            "pages/settings/trust-family-card.slint",
            "pages/settings/control-geoip-card.slint",
            "pages/settings/proxy-web-console-card.slint",
            "pages/settings/credentials-card.slint",
            "pages/settings/tunnel-policy-card.slint",
            "pages/settings/tunnel-sections-card.slint",
            "pages/settings/runtime-policy-card.slint",
            "pages/settings/daemon-controls-card.slint",
            "pages/settings/network-transports-card.slint",
            "pages/settings/client-listeners-card.slint",
        ] {
            assert!(
                names.iter().any(|name| name == expected),
                "missing ui/{expected}"
            );
        }
        assert!(
            names.len() >= 28,
            "expected modular Slint source tree, got {} files",
            names.len()
        );
        for (path, text) in &files {
            let name = relative(path);
            assert!(
                text.lines().any(|line| line.trim_start().starts_with("//")),
                "ui/{name} should contain explanatory comments"
            );
        }
        let dashboard = files
            .iter()
            .find(|(path, _)| relative(path) == "dashboard.slint")
            .map(|(_, text)| text.as_str())
            .unwrap();
        for import in [
            "import { Theme } from \"theme.slint\";",
            "import { Tray } from \"tray.slint\";",
            "import { DashboardPage } from \"pages/dashboard-page.slint\";",
            "import { NetworkPage } from \"pages/network-page.slint\";",
            "import { NetDbPage } from \"pages/netdb-page.slint\";",
            "import { TunnelsPage } from \"pages/tunnels-page.slint\";",
            "import { DestinationsPage } from \"pages/destinations-page.slint\";",
            "import { ServicesPage } from \"pages/services-page.slint\";",
            "import { LogsPage } from \"pages/logs-page.slint\";",
            "import { SettingsPage } from \"pages/settings-page.slint\";",
        ] {
            assert!(
                dashboard.contains(import),
                "dashboard shell missing import {import}"
            );
        }
    }

    #[test]
    fn dashboard_markup_has_accessibility_landmarks_and_complete_tray_pages() {
        let (_, files) = slint_sources();
        let markup = files
            .iter()
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for expected in [
            "accessible-role: navigation;",
            "accessible-role: banner;",
            "accessible-role: content-info;",
            "accessible-role: groupbox;",
            "accessible-role: combobox;",
            "accessible-role: checkbox;",
            "accessible-role: main;",
            "accessible-live-region:",
            "accessible-description: root.subtitle;",
            "accessible-label: root.label;",
            "label: \"Peer details\"",
            "label: \"Country summary\"",
            "label: \"Known NetDb routers\"",
            "columns: [\"COUNTRY\", \"ROUTER\", \"ROLE\", \"CAPS\", \"VERSION\", \"ENDPOINT\", \"AGE\"]",
            "rows: root.netdb-router-rows;",
            "if root.page == 7: NetDbPage {",
            "icon: @image-url(\"tray-icon.png\");",
            "export component Spirit inherits Image",
            "source: @image-url(\"../tray-icon.svg\");",
            "label: \"Tunnel pool details\"",
            "label: \"Local destinations, leases and streams\"",
            "label: \"Client services and forwarders\"",
            "label: \"Filtered log entries\"",
            "callback hide-window();",
            "root.hide-window();",
            "callback toggle-window();",
            "clicked => { root.toggle-window(); }",
            "options: [\"socks\", \"http\", \"sam\", \"i2cp\", \"tcp-client\", \"tcp-server\", \"udp\"]",
            "options: [\"client\", \"server\"]",
            "options: [\"debug\", \"info\", \"warn\", \"error\", \"critical\", \"none\"]",
            "value <=> root.cfg-ipv4-input;",
            "value <=> root.tf-new-dest-input;",
            "text <=> root.cfg-http-password-input;",
            "text <=> root.cfg-i2pcontrol-password-input;",
            "input-type: root.password ? InputType.password : InputType.text;",
            "accessible-value: root.password ? \"\" : root.text;",
            "value <=> root.cfg-preset-input;",
            "options: [\"custom\", \"low bandwidth\", \"balanced\", \"high throughput\"]",
            "callback apply-config-preset();",
            "root.apply-config-preset();",
            "destinations-scroll.copy-all();",
            "services-scroll.copy-all();",
            "Read more ▾",
            "Show less ▴",
            "AppearanceCard",
            "ui-scale-changed(value) =>",
            "ui-refresh-changed(value) =>",
            "options: [\"100%\", \"115%\", \"130%\"]",
            "options: [\"0.5 s\", \"1 s\", \"2 s\", \"3 s\", \"5 s\", \"10 s\"]",
            "details-open <=> root.details-open;",
            "font-size: 15px * Theme.font-scale;",
            "component SettingsIndexItem",
            "SettingsIndexItem {",
            "label: \"← All settings\";",
            "private property <int> section: 0;",
            "if root.section == 1: AppearanceCard {",
            "if root.section == 2: ConfigEditorCard {",
            "if root.section == 13: RuntimePolicyCard {",
            "component DataTable",
            "columns: [\"DIR\", \"STATE\", \"FIRST HOP\", \"HOPS\", \"AGE\", \"ID\"]",
            "columns: [\"TYPE\", \"ENDPOINT\", \"ROUTER\", \"COUNTRY\", \"DETAILS\"]",
            "columns: [\"COUNTRY\", \"PEERS\", \"SHARE\"]",
            "columns: [\"STATE\", \"KIND\", \"NAME\", \"LISTEN\", \"TARGET / LOCAL\", \"MAX\", \"ACL\"]",
            "columns: [\"TYPE\", \"ADDRESS\", \"ALIASES\", \"LEASESETS\", \"STREAMS\"]",
            "columns: [\"DESTINATION\", \"ID\", \"REMOTE\", \"SENT\", \"RECEIVED\"]",
            "columns: [\"TIME\", \"LEVEL\", \"SOURCE\", \"MESSAGE\"]",
            "rows: root.tunnel-rows;",
            "rows: root.peer-rows;",
            "rows: root.country-rows;",
            "rows: root.service-rows;",
            "rows: root.destination-rows;",
            "rows: root.stream-rows;",
            "rows: root.log-rows;",
            "font-family: root.monospace ? \"monospace\" : \"sans-serif\";",
        ] {
            assert!(
                markup.contains(expected),
                "dashboard markup missing {expected}"
            );
        }
        for page in 0..=7 {
            let entry = format!("root.show-page({page})");
            assert!(markup.contains(&entry), "tray menu missing {entry}");
        }
        for forbidden in [
            "component CountryMap",
            "country-map-commands",
            "country-map-note",
            "spark: root.",
            "sparkline",
            "commands: root.",
        ] {
            assert!(
                !markup.contains(forbidden),
                "dashboard markup still contains graph marker {forbidden}"
            );
        }
    }

    #[test]
    fn operational_pages_have_hover_help_and_roomier_forms() {
        let (_, files) = slint_sources();
        for (name, spacing_marker) in [
            ("network-page.slint", "y: 82px"),
            ("netdb-page.slint", "y: 82px"),
            ("destinations-page.slint", "y: 88px"),
            ("services-page.slint", "y: 90px"),
            ("logs-page.slint", "y: 82px"),
        ] {
            let text = files
                .iter()
                .find(|(path, _)| path.to_string_lossy().ends_with(name))
                .map(|(_, text)| text.as_str())
                .unwrap_or_else(|| panic!("missing {name}"));
            assert!(text.contains("FieldLabel {"), "{name} lacks hover labels");
            assert!(text.contains("tip: \""), "{name} lacks hover help text");
            assert!(
                text.contains(spacing_marker),
                "{name} did not adopt roomier form spacing"
            );
        }
        let tunnels = files
            .iter()
            .find(|(path, _)| path.to_string_lossy().ends_with("tunnels-page.slint"))
            .map(|(_, text)| text.as_str())
            .unwrap();
        assert!(tunnels.contains("Clients (conn / listen)"));
        assert!(tunnels.contains("TRANSIT TUNNELS"));
        assert!(tunnels.contains("transit-tunnels-text"));
        assert!(tunnels.contains("transit-note"));
        let dashboard = files
            .iter()
            .find(|(path, _)| path.to_string_lossy().ends_with("dashboard.slint"))
            .map(|(_, text)| text.as_str())
            .unwrap();
        assert!(dashboard.contains("@markdown(\"\\{root.socket-text}\")"));
    }

    #[test]
    fn dashboard_detail_rows_have_value_tooltips_and_aligned_layout() {
        let (_, files) = slint_sources();
        let page = files
            .iter()
            .find(|(path, _)| path.to_string_lossy().ends_with("dashboard-page.slint"))
            .map(|(_, text)| text.as_str())
            .unwrap();
        assert!(page.contains("tip: \"I2P network number"));
        assert!(page.contains("tip: \"Most common country"));
        assert!(page.contains("tip: \"Configured percentage"));
        assert!(page.contains("tip: \"Local client listener protocols"));
        assert!(page.contains("tip: \"Active TCP client/server and UDP"));
        assert!(page.matches("KeyValue {").count() >= 10);
        assert!(page.matches("divider: true").count() >= 8);
        let display = files
            .iter()
            .find(|(path, _)| path.to_string_lossy().ends_with("components/display.slint"))
            .map(|(_, text)| text.as_str())
            .unwrap();
        assert!(display.contains("export component KeyValue"));
        assert!(display.contains("in property <string> tip: \"\";"));
        assert!(display.contains("horizontal-alignment: right;"));
        assert!(display.contains("InfoTip"));
        let tunnels = files
            .iter()
            .find(|(path, _)| path.to_string_lossy().ends_with("tunnels-page.slint"))
            .map(|(_, text)| text.as_str())
            .unwrap();
        assert!(tunnels.contains("tip: \"Established outbound / inbound tunnel"));
    }

    #[test]
    fn settings_cards_have_plain_language_help_tips_and_roomier_details() {
        let (root, files) = slint_sources();
        let markup = files
            .iter()
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(markup.contains("export component FieldLabel"));
        assert!(markup.contains("in property <length> details-height: 124px;"));
        assert!(markup.contains("font-size: 12px * Theme.font-scale; wrap: word-wrap;"));
        let mut card_count = 0;
        for (path, text) in &files {
            let name = path.to_string_lossy();
            if !name.ends_with("-card.slint") {
                continue;
            }
            card_count += 1;
            assert!(
                text.contains("details: \""),
                "{name} is missing its Read more explanation"
            );
            assert!(
                text.contains("tip: \""),
                "{name} is missing a hover help description"
            );
            if !name.ends_with("runtime-policy-card.slint") {
                assert!(
                    text.contains("FieldLabel {"),
                    "{name} should use labeled hover-help fields"
                );
            }
        }
        assert!(
            card_count >= 12,
            "expected all settings cards, got {card_count}"
        );
        let network = files
            .iter()
            .find(|(path, _)| {
                path.to_string_lossy()
                    .ends_with("network-transports-card.slint")
            })
            .map(|(_, text)| text.as_str())
            .unwrap();
        assert!(network.contains("text: \"NAT enabled\""));
        assert!(network.contains("Lets Ghosts work behind a home router"));
        assert!(!root.as_os_str().is_empty());
    }
}
