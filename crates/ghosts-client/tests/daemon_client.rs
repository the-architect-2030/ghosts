#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ghosts_client::daemon_client::DaemonClient;
use std::{
    io::{Read, Write},
    os::unix::net::UnixListener,
};

#[test]
fn daemon_client_parses_router_info_and_shutdown() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-ui-test-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            if input.contains("RouterInfo") {
                stream
                    .write_all(br#"{"id":1,"result":{"Version":"0.1.0","Status":"ready","Uptime":42},"error":null}"#)
                    .unwrap();
            } else {
                stream
                    .write_all(br#"{"id":2,"result":{},"error":null}"#)
                    .unwrap();
            }
        }
    });
    let client = DaemonClient::new(&path);
    let info = client.router_info().unwrap();
    assert_eq!(info.version, "0.1.0");
    assert_eq!(info.status, "ready");
    assert_eq!(info.uptime_seconds, 42);
    client.shutdown().unwrap();
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_reports_unavailable_socket() {
    let client = DaemonClient::new("/tmp/opencode/definitely-missing-ghosts.sock");
    assert!(client.router_info().is_err());
}

#[test]
fn daemon_client_parses_runtime_status() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-ui-status-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut input = String::new();
        stream.read_to_string(&mut input).unwrap();
        assert!(input.contains("RuntimeStatus"));
        stream
            .write_all(
                br#"{"id":3,"result":{"Version":"0.1.0","Status":"live","Uptime":12,"Network":2,"DescriptorBytes":900,"Peers":1,"NtcpConnections":1,"OutboundTunnels":2,"InboundTunnels":2,"NetDbRouters":7,"Streams":3,"ClientConnections":4,"ClientListeners":2,"Socks":true,"HttpProxy":true,"Sam":true,"I2cp":false,"TcpClientForwards":1,"TcpServerForwards":2,"UdpForwarders":3,"AddressBookEntries":4,"Ssu2":true,"BandwidthKbps":256},"error":null}"#,
            )
            .unwrap();
    });
    let client = DaemonClient::new(&path);
    let status = client.runtime_status().unwrap();
    assert_eq!(status.version, "0.1.0");
    assert_eq!(status.status, "live");
    assert_eq!(status.uptime_seconds, 12);
    assert_eq!(status.network, 2);
    assert_eq!(status.descriptor_bytes, 900);
    assert_eq!(status.peers, 1);
    assert_eq!(status.ntcp_connections, 1);
    assert_eq!(status.outbound_tunnels, 2);
    assert_eq!(status.inbound_tunnels, 2);
    assert_eq!(status.netdb_routers, 7);
    assert_eq!(status.streams, 3);
    assert_eq!(status.client_connections, 4);
    assert_eq!(status.client_listeners, 2);
    assert!(status.socks);
    assert!(status.http_proxy);
    assert!(status.sam);
    assert!(!status.i2cp);
    assert_eq!(status.tcp_client_forwards, 1);
    assert_eq!(status.tcp_server_forwards, 2);
    assert_eq!(status.udp_forwarders, 3);
    assert_eq!(status.address_book_entries, 4);
    assert!(status.ssu2_enabled);
    assert_eq!(status.bandwidth_kbps, 256);
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_parses_network_setting_update() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-ui-net-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut input = String::new();
        stream.read_to_string(&mut input).unwrap();
        assert!(input.contains("NetworkSetting"));
        assert!(input.contains("i2p.router.net.bw.in"));
        stream
            .write_all(
                br#"{"id":4,"result":{"i2p.router.net.bw.in":256,"i2p.router.net.bw.out":256},"error":null}"#,
            )
            .unwrap();
    });
    let client = DaemonClient::new(&path);
    let setting = client.network_setting(256).unwrap();
    assert_eq!(setting.inbound_kbps, 256);
    assert_eq!(setting.outbound_kbps, 256);
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_parses_config_snapshot_and_reload() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-ui-cfg-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            if input.contains("ConfigGet") {
                stream
                    .write_all(
                        br#"{"id":5,"result":{"BandwidthKbps":128,"LogLevel":"warn","Share":50,"NtpEnabled":true,"NtpIntervalHours":24,"NtpServers":["127.0.0.2:123"],"ConfigPathConfigured":true,"ReloadRequested":false,"LastReload":{"ok":true,"message":"configuration applied"}},"error":null}"#,
                    )
                    .unwrap();
            } else {
                assert!(input.contains("RouterManager"));
                assert!(input.contains("Reload"));
                stream
                    .write_all(br#"{"id":6,"result":{"ReloadRequested":true},"error":null}"#)
                    .unwrap();
            }
        }
    });
    let client = DaemonClient::new(&path);
    let config = client.config_get().unwrap();
    assert_eq!(config.bandwidth_kbps, 128);
    assert_eq!(config.log_level, "warn");
    assert_eq!(config.share, 50);
    assert!(config.ntp_enabled);
    assert_eq!(config.ntp_interval_hours, 24);
    assert!(config.config_path_configured);
    assert_eq!(config.last_reload_ok, Some(true));
    assert_eq!(config.last_reload_message, "configuration applied");
    client.reload_config().unwrap();
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}
