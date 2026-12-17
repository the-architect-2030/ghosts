//! Linux Slint client for the Ghosts daemon. Runs as a separate process and
//! reconnects to the local Unix control socket; closing the UI never stops the
//! daemon.
slint::include_modules!();

use ghosts_client::daemon_client::DaemonClient;
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

fn main() {
    let mut minimized = false;
    let mut socket = DaemonClient::default_socket()
        .ok()
        .map(|c| c.path().to_owned());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--minimized" => minimized = true,
            "--socket" => {
                socket = args.next().map(PathBuf::from);
                if socket.is_none() {
                    eprintln!("ghosts-ui: --socket requires a path");
                    std::process::exit(2);
                }
            }
            _ => {
                eprintln!("ghosts-ui: unknown argument; use --minimized [--socket PATH]");
                std::process::exit(2);
            }
        }
    }
    let dashboard = Dashboard::new().expect("create Slint dashboard");
    let tray = Tray::new().expect("create Slint tray icon");
    let stop = Arc::new(AtomicBool::new(false));
    {
        let dashboard = dashboard.as_weak();
        let stop = stop.clone();
        tray.on_open(move || {
            if let Some(dashboard) = dashboard.upgrade() {
                let _ = dashboard.show();
            }
        });
        tray.on_quit(move || {
            stop.store(true, Ordering::Relaxed);
            let _ = slint::quit_event_loop();
        });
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
    let shutdown_socket = socket.clone();
    let shutdown_weak = dashboard.as_weak();
    dashboard.on_shutdown_requested(move || {
        let weak = shutdown_weak.clone();
        let path = shutdown_socket.clone();
        thread::spawn(move || {
            let note = match path {
                Some(path) => match DaemonClient::new(path).shutdown() {
                    Ok(()) => "Shutdown requested; daemon is closing.".to_owned(),
                    Err(error) => format!("Shutdown failed: {error}"),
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
    let bandwidth_socket = socket.clone();
    let bandwidth_weak = dashboard.as_weak();
    dashboard.on_apply_bandwidth(move || {
        let weak_for_value = bandwidth_weak.clone();
        let value = weak_for_value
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
            let (note, current) = match path {
                Some(path) => match DaemonClient::new(path).network_setting(kbps) {
                    Ok(setting) => (
                        "Applied".to_owned(),
                        format!("{} KiB/s", setting.inbound_kbps),
                    ),
                    Err(error) => (format!("Failed: {error}"), String::new()),
                },
                None => ("No runtime socket".to_owned(), String::new()),
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(dashboard) = weak.upgrade() {
                    dashboard.set_bandwidth_note(note.into());
                    if !current.is_empty() {
                        dashboard.set_bandwidth_current(current.into());
                    }
                }
            });
        });
    });
    let weak = dashboard.as_weak();
    let stop_worker = stop.clone();
    let client = socket.map(DaemonClient::new);
    thread::spawn(move || {
        let mut revision = None;
        while !stop_worker.load(Ordering::Relaxed) {
            let update = match &client {
                Some(client) => match client.state_snapshot(revision) {
                    Ok(Some(snapshot)) => {
                        revision = Some(snapshot.revision);
                        Some(Some(snapshot.runtime))
                    }
                    Ok(None) => None,
                    Err(_) => {
                        revision = None;
                        Some(None)
                    }
                },
                None => Some(None),
            };
            let Some(status) = update else {
                for _ in 0..4 {
                    if stop_worker.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                continue;
            };
            let weak = weak.clone();
            if let Some(status) = status {
                let published = format!("{} · {}", status.status, status.version);
                let router_state = format!(
                    "live · {} NetDb · {} streams",
                    status.netdb_routers, status.streams
                );
                let peers = format!("{} ({} NTCP2)", status.peers, status.ntcp_connections);
                let tunnels = format!(
                    "{} / {} (+{} / +{})",
                    status.outbound_tunnels,
                    status.inbound_tunnels,
                    status.outbound_tunnel_pending,
                    status.inbound_tunnel_pending
                );
                let netdb = status.netdb_routers.to_string();
                let uptime = format!("{}s", status.uptime_seconds);
                let bytes = i32::try_from(status.descriptor_bytes).unwrap_or(i32::MAX);
                let network = i32::from(u8::try_from(status.network).unwrap_or(2));
                let service = |enabled: bool, name: &str| {
                    if enabled {
                        name.to_owned()
                    } else {
                        String::new()
                    }
                };
                let mut enabled = Vec::new();
                for (on, name) in [
                    (status.socks, "SOCKS"),
                    (status.http_proxy, "HTTP"),
                    (status.sam, "SAM"),
                    (status.i2cp, "I2CP"),
                ] {
                    let value = service(on, name);
                    if !value.is_empty() {
                        enabled.push(value);
                    }
                }
                let services = if enabled.is_empty() {
                    "None".to_owned()
                } else {
                    enabled.join(" · ")
                };
                let forwarders = format!(
                    "TCP {} client / {} server · UDP {}",
                    status.tcp_client_forwards, status.tcp_server_forwards, status.udp_forwarders
                );
                let ssu2 = if status.ssu2_enabled {
                    "Enabled"
                } else {
                    "Disabled"
                }
                .to_owned();
                let hosts = status.address_book_entries.to_string();
                let bandwidth = format!("{} KiB/s", status.bandwidth_kbps);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(dashboard) = weak.upgrade() {
                        dashboard.set_loaded(true);
                        dashboard.set_live(true);
                        dashboard.set_network(network);
                        dashboard.set_bytes(bytes);
                        dashboard.set_published(published.into());
                        dashboard.set_router_state(router_state.into());
                        dashboard.set_peer_text(peers.into());
                        dashboard.set_tunnel_text(tunnels.into());
                        dashboard.set_netdb_text(netdb.into());
                        dashboard.set_uptime_text(uptime.into());
                        dashboard.set_services_text(services.into());
                        dashboard.set_forwarders_text(forwarders.into());
                        dashboard.set_ssu2_text(ssu2.into());
                        dashboard.set_hosts_text(hosts.into());
                        dashboard.set_bandwidth_current(bandwidth.into());
                    }
                });
            } else {
                let published = match &client {
                    Some(client) => match client.router_info() {
                        Ok(info) => format!("{} · {}", info.status, info.version),
                        Err(_) => "Daemon unavailable".to_owned(),
                    },
                    None => "No runtime socket".to_owned(),
                };
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(dashboard) = weak.upgrade() {
                        dashboard.set_loaded(false);
                        dashboard.set_live(false);
                        dashboard.set_network(2);
                        dashboard.set_bytes(0);
                        dashboard.set_published(published.into());
                        dashboard.set_router_state("Offline".into());
                        dashboard.set_peer_text("None".into());
                        dashboard.set_tunnel_text("None".into());
                        dashboard.set_netdb_text("0".into());
                        dashboard.set_uptime_text("—".into());
                        dashboard.set_services_text("None".into());
                        dashboard.set_forwarders_text("None".into());
                        dashboard.set_ssu2_text("Disabled".into());
                        dashboard.set_hosts_text("0".into());
                        dashboard.set_bandwidth_current("—".into());
                    }
                });
            }
            for _ in 0..4 {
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
