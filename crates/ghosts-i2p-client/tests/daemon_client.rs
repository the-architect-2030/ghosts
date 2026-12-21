#![cfg(target_os = "linux")]
use ghosts_i2p_client::daemon_client::{ConfigUpdate, DaemonClient};
use std::{
    io::{Read, Write},
    os::unix::net::UnixListener,
};

#[test]
fn daemon_client_parses_router_info_and_shutdown() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-test-{}.sock", std::process::id()));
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
    let missing = std::env::temp_dir().join("definitely-missing-ghosts-i2p.sock");
    let client = DaemonClient::new(&missing);
    assert!(client.router_info().is_err());
}

#[test]
fn daemon_client_parses_runtime_status() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-status-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut input = String::new();
        stream.read_to_string(&mut input).unwrap();
        assert!(input.contains("RuntimeStatus"));
        stream
            .write_all(
                br#"{"id":3,"result":{"Version":"0.1.0","Status":"live","Uptime":12,"Network":2,"DescriptorBytes":900,"Peers":1,"NtcpConnections":1,"OutboundTunnels":2,"InboundTunnels":2,"NetDbRouters":7,"Streams":3,"ClientConnections":4,"ClientListeners":2,"Socks":true,"HttpProxy":true,"Sam":true,"I2cp":false,"TcpClientForwards":1,"TcpServerForwards":2,"UdpForwarders":3,"AddressBookEntries":4,"Ssu2":true,"BandwidthKbps":256,"TransitTunnels":11},"error":null}"#,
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
    assert_eq!(status.transit_tunnels, 11);
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_parses_paged_netdb_router_list() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-netdb-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut input = String::new();
        stream.read_to_string(&mut input).unwrap();
        assert!(input.contains("\"NetDbRouters\""), "{input}");
        assert!(input.contains("\"Search\":\"germany\""), "{input}");
        assert!(input.contains("\"Kind\":\"floodfill\""), "{input}");
        assert!(input.contains("\"Offset\":100"), "{input}");
        assert!(input.contains("\"Limit\":100"), "{input}");
        stream
            .write_all(
                br#"{"id":31,"result":{"Total":4467,"Matched":12,"Offset":100,"Limit":100,"Floodfills":431,"Countries":52,"Routers":[{"router":"aabb","country":"DE","countryName":"Germany","caps":"Rf","version":"0.9.71","endpoint":"ntcp2 1.2.3.4:4567","addresses":2,"ageSeconds":120,"floodfill":true,"connected":true}]},"error":null}"#,
            )
            .unwrap();
    });
    let client = DaemonClient::new(&path);
    let page = client
        .netdb_routers("germany", "floodfill", 100, 100)
        .unwrap();
    assert_eq!(page.total, 4_467);
    assert_eq!(page.matched, 12);
    assert_eq!(page.offset, 100);
    assert_eq!(page.limit, 100);
    assert_eq!(page.floodfills, 431);
    assert_eq!(page.countries, 52);
    assert_eq!(page.routers.len(), 1);
    assert_eq!(page.routers[0].router, "aabb");
    assert_eq!(page.routers[0].country, "DE");
    assert_eq!(page.routers[0].country_name, "Germany");
    assert_eq!(page.routers[0].endpoint, "ntcp2 1.2.3.4:4567");
    assert_eq!(page.routers[0].addresses, 2);
    assert_eq!(page.routers[0].age_seconds, 120);
    assert!(page.routers[0].floodfill);
    assert!(page.routers[0].connected);
    assert!(client.netdb_routers("x", "bad", 0, 100).is_err());
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_parses_network_setting_update() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-net-{}.sock", std::process::id()));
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
    let path = dir.join(format!("ghosts-i2p-ui-cfg-{}.sock", std::process::id()));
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
                        br#"{"id":5,"result":{"BandwidthKbps":128,"LogLevel":"warn","Share":50,"NtpEnabled":true,"NtpIntervalHours":24,"NtpServers":["127.0.0.2:123"],"ConfigPathConfigured":true,"Port":4567,"Ipv4":true,"Ipv6":false,"PersistProfiles":false,"PersistAddressbook":true,"PersistNetdbIntervalSeconds":45,"TrustEnabled":true,"TrustHidden":false,"TrustRouters":["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="],"Family":"myfamily","TrustFamily":"family-a, family-b","Notransit":true,"MaxTransitTunnels":64,"NtpFromPeers":true,"AddressbookEnabled":true,"HttpProxyEnabled":true,"HttpProxyAddress":"127.0.0.5","HttpProxyPort":4445,"SocksProxyEnabled":true,"SocksProxyAddress":"127.0.0.6","SocksProxyPort":4448,"HttpEnabled":true,"HttpAddress":"127.0.0.7","HttpPort":7071,"HttpAuth":false,"HttpUser":"console-user","HttpStrictHeaders":true,"HttpHostname":"console.local","HttpWebroot":"/console","HttpLang":"english","HttpShowTotalTcsr":true,"HttpTheme":"dark","HttpPasswordSet":true,"I2pControlPasswordSet":true,"SamEnabled":true,"I2cpEnabled":false,"I2pControlEnabled":true,"I2pControlAddress":"127.0.0.9","I2pControlPort":7659,"I2pControlCert":"control.crt.pem","I2pControlKey":"control.key.pem","CertsDir":"/etc/ghosts-i2p/certs","PrecomputationElgamal":false,"Floodfill":false,"ExploratoryOutboundLength":4,"ExploratoryOutboundQuantity":6,"ExploratoryInboundLength":5,"ExploratoryInboundQuantity":7,"HttpProxyInboundLength":2,"HttpProxyOutboundLength":4,"HttpProxyInboundQuantity":6,"HttpProxyOutboundQuantity":8,"HttpProxyProfile":2,"HttpProxyMaxWindow":256,"HttpProxyCloseIdleMs":1234,"HttpProxyNewDestOnResume":true,"SocksProxyInboundLength":1,"SocksProxyOutboundLength":5,"SocksProxyInboundQuantity":7,"SocksProxyOutboundQuantity":9,"SocksProxyProfile":2,"SocksProxyMaxWindow":128,"SocksProxyCloseIdleMs":5678,"SocksProxyNewDestOnResume":false,"SharedDestInboundLength":2,"SharedDestOutboundLength":4,"SharedDestInboundQuantity":5,"SharedDestOutboundQuantity":6,"SharedDestProfile":2,"ReloadRequested":false,"LastReload":{"ok":true,"message":"configuration applied"}},"error":null}"#,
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
    assert_eq!(config.port, 4567);
    assert!(config.ipv4);
    assert!(!config.ipv6);
    assert!(!config.persist_profiles);
    assert!(config.persist_addressbook);
    assert_eq!(config.persist_netdb_interval_seconds, 45);
    assert!(config.trust_enabled);
    assert!(!config.trust_hidden);
    assert_eq!(
        config.trust_routers,
        vec!["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="]
    );
    assert_eq!(config.family, "myfamily");
    assert_eq!(config.trust_family, "family-a, family-b");
    assert!(config.notransit);
    assert_eq!(config.max_transit_tunnels, 64);
    assert!(config.ntp_from_peers);
    assert!(config.addressbook_enabled);
    assert!(config.httpproxy_enabled);
    assert_eq!(config.httpproxy_address, "127.0.0.5");
    assert_eq!(config.httpproxy_port, 4445);
    assert!(config.socksproxy_enabled);
    assert_eq!(config.socksproxy_address, "127.0.0.6");
    assert_eq!(config.socksproxy_port, 4448);
    assert!(config.http_enabled);
    assert_eq!(config.http_address, "127.0.0.7");
    assert_eq!(config.http_port, 7071);
    assert!(!config.http_auth);
    assert_eq!(config.http_user, "console-user");
    assert!(config.http_strict_headers);
    assert_eq!(config.http_hostname, "console.local");
    assert_eq!(config.http_webroot, "/console");
    assert_eq!(config.http_lang, "english");
    assert!(config.http_show_total_tcsr);
    assert_eq!(config.http_theme, "dark");
    assert!(config.http_password_set);
    assert!(config.i2pcontrol_password_set);
    assert!(config.sam_enabled);
    assert!(!config.i2cp_enabled);
    assert!(config.i2pcontrol_enabled);
    assert_eq!(config.i2pcontrol_address, "127.0.0.9");
    assert_eq!(config.i2pcontrol_port, 7659);
    assert_eq!(config.i2pcontrol_cert, "control.crt.pem");
    assert_eq!(config.i2pcontrol_key, "control.key.pem");
    assert_eq!(config.certs_dir, "/etc/ghosts-i2p/certs");
    assert!(!config.precomputation_elgamal);
    assert!(!config.floodfill);
    assert_eq!(config.exploratory_outbound_length, 4);
    assert_eq!(config.exploratory_outbound_quantity, 6);
    assert_eq!(config.exploratory_inbound_length, 5);
    assert_eq!(config.exploratory_inbound_quantity, 7);
    assert_eq!(config.httpproxy_inbound_length, 2);
    assert_eq!(config.httpproxy_outbound_length, 4);
    assert_eq!(config.httpproxy_inbound_quantity, 6);
    assert_eq!(config.httpproxy_outbound_quantity, 8);
    assert_eq!(config.httpproxy_profile, 2);
    assert_eq!(config.httpproxy_max_window, 256);
    assert_eq!(config.httpproxy_close_idle_ms, 1234);
    assert!(config.httpproxy_new_dest_on_resume);
    assert_eq!(config.socksproxy_inbound_length, 1);
    assert_eq!(config.socksproxy_outbound_length, 5);
    assert_eq!(config.socksproxy_inbound_quantity, 7);
    assert_eq!(config.socksproxy_outbound_quantity, 9);
    assert_eq!(config.socksproxy_profile, 2);
    assert_eq!(config.socksproxy_max_window, 128);
    assert_eq!(config.socksproxy_close_idle_ms, 5678);
    assert!(!config.socksproxy_new_dest_on_resume);
    assert_eq!(config.shareddest_inbound_length, 2);
    assert_eq!(config.shareddest_outbound_length, 4);
    assert_eq!(config.shareddest_inbound_quantity, 5);
    assert_eq!(config.shareddest_outbound_quantity, 6);
    assert_eq!(config.shareddest_profile, 2);
    assert_eq!(config.last_reload_ok, Some(true));
    assert_eq!(config.last_reload_message, "configuration applied");
    client.reload_config().unwrap();
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_parses_revisioned_state_snapshot() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-snap-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            if input.contains("\"Since\":7") {
                stream
                    .write_all(br#"{"id":8,"result":{"Revision":7,"Unchanged":true},"error":null}"#)
                    .unwrap();
            } else {
                assert!(input.contains("StateSnapshot"));
                stream
                    .write_all(
                        br#"{"id":8,"result":{"Revision":7,"Router":{"Version":"1.2.3","Status":"live","Uptime":42,"Network":2,"DescriptorBytes":300},"Stats":{"Peers":3,"NtcpConnections":2,"OutboundTunnels":1,"OutboundTunnelPending":1,"InboundTunnels":2,"InboundTunnelPending":0,"NetDbRouters":9,"Streams":1,"ClientConnections":4,"ClientListeners":2,"Socks":true,"HttpProxy":false,"Sam":true,"I2cp":false,"TcpClientForwards":1,"TcpServerForwards":0,"UdpForwarders":1,"AddressBookEntries":5,"Ssu2":true,"BandwidthKbps":128,"TransitTunnels":5},"Config":{"BandwidthKbps":128,"LogLevel":"warn","Share":50,"NtpEnabled":true,"NtpIntervalHours":24,"NtpServers":[],"ConfigPathConfigured":true,"ReloadRequested":false,"LastReload":null},"TunnelConfig":{"Configured":true,"Sections":[{"name":"web","kind":"client","summary":"client 127.0.0.1:16668 -> example.i2p:80 keys=transient"}],"LastOk":true,"LastMessage":"tunnel section web added; restart required"},"DestinationList":[],"PeerList":[],"ServiceList":[],"TunnelList":{"Outbound":1,"OutboundPending":1,"Inbound":2,"InboundPending":0},"Logs":[],"LogsDropped":0},"error":null}"#,
                    )
                    .unwrap();
            }
        }
    });
    let client = DaemonClient::new(&path);
    let snapshot = client.state_snapshot(None).unwrap().unwrap();
    assert_eq!(snapshot.revision, 7);
    assert_eq!(snapshot.runtime.version, "1.2.3");
    assert_eq!(snapshot.runtime.peers, 3);
    assert_eq!(snapshot.runtime.outbound_tunnel_pending, 1);
    assert_eq!(snapshot.runtime.inbound_tunnel_pending, 0);
    assert_eq!(snapshot.runtime.bandwidth_kbps, 128);
    assert_eq!(snapshot.runtime.transit_tunnels, 5);
    assert_eq!(snapshot.config.log_level, "warn");
    assert!(snapshot.config.ntp_enabled);
    assert!(snapshot.tunnel_config.configured);
    assert_eq!(snapshot.tunnel_config.sections.len(), 1);
    assert_eq!(snapshot.tunnel_config.sections[0].name, "web");
    assert_eq!(snapshot.tunnel_config.sections[0].kind, "client");
    assert_eq!(snapshot.tunnel_config.last_ok, Some(true));
    assert_eq!(
        snapshot.tunnel_config.last_message,
        "tunnel section web added; restart required"
    );
    assert!(client.state_snapshot(Some(7)).unwrap().is_none());
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_sends_restart_request() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-restart-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut input = String::new();
        stream.read_to_string(&mut input).unwrap();
        assert!(input.contains("RouterManager"));
        assert!(input.contains("Restart"));
        stream
            .write_all(br#"{"id":9,"result":{},"error":null}"#)
            .unwrap();
    });
    let client = DaemonClient::new(&path);
    client.restart().unwrap();
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_parses_services_and_logs_tail() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-logs-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            if input.contains("LogsTail") {
                assert!(input.contains("\"Limit\":10"));
                assert!(input.contains("\"Level\":\"warn\""));
                stream
                    .write_all(
                        br#"{"id":10,"result":{"Logs":[{"time":55,"level":"warn","source":"config","message":"reloaded \"ok\""},{"time":56,"level":"info","source":"router","message":"started"}],"Dropped":2,"Revision":4},"error":null}"#,
                    )
                    .unwrap();
            } else {
                assert!(input.contains("StateSnapshot"));
                stream
                    .write_all(
                        br#"{"id":8,"result":{"Revision":4,"Router":{"Version":"1.0","Status":"live","Uptime":5,"Network":2,"DescriptorBytes":512},"Stats":{"Peers":1,"NtcpConnections":1,"OutboundTunnels":0,"InboundTunnels":0,"NetDbRouters":2,"Streams":0,"ClientConnections":0,"ClientListeners":1,"Socks":true,"HttpProxy":false,"Sam":false,"I2cp":false,"TcpClientForwards":0,"TcpServerForwards":0,"UdpForwarders":0,"AddressBookEntries":0,"Ssu2":true,"BandwidthKbps":64},"Config":{"BandwidthKbps":64,"LogLevel":"info","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"ConfigPathConfigured":false,"ReloadRequested":false,"LastReload":null},"DestinationList":[{"address":"site.i2p","aliases":["site.i2p","abc.b32.i2p"],"transient":true,"leasesets":[{"address":"abc.b32.i2p","type":3,"encType":4}],"streams":[{"id":7,"destination":"remote.b32.i2p","sent":10,"received":20}]}],"TunnelEntries":[{"direction":"outbound","state":"active","firstHop":"aabb","hops":2,"ageSeconds":12,"tunnelId":0}],"PeerList":[{"router":"aa","transport":"ssu2","endpoint":"8.8.8.8:4567","country":"US","countryName":"United States"}],"ServiceList":[{"name":"SOCKS","kind":"socks","enabled":true,"listen":"127.0.0.1:4447","localDestination":"site.i2p","target":"","acl":"local service","maxConnections":0,"allowedPeers":[]}],"TunnelList":{"Outbound":0,"OutboundPending":0,"Inbound":0,"InboundPending":0},"GeoIP":{"Configured":true,"Loaded":true,"Prefixes":10,"Countries":2,"Message":"Offline GeoIP dataset loaded"},"Logs":[],"LogsDropped":0},"error":null}"#,
                    )
                    .unwrap();
            }
        }
    });
    let client = DaemonClient::new(&path);
    let snapshot = client.state_snapshot(None).unwrap().unwrap();
    assert_eq!(snapshot.peers.len(), 1);
    assert_eq!(snapshot.peers[0].country, "US");
    assert_eq!(snapshot.peers[0].country_name, "United States");
    assert_eq!(snapshot.destinations.len(), 1);
    assert_eq!(snapshot.destinations[0].address, "site.i2p");
    assert_eq!(
        snapshot.destinations[0].aliases,
        vec!["site.i2p", "abc.b32.i2p"]
    );
    assert!(snapshot.destinations[0].transient);
    assert_eq!(snapshot.destinations[0].leasesets[0].store_type, 3);
    assert_eq!(snapshot.destinations[0].streams[0].sent, 10);
    assert_eq!(snapshot.tunnels.len(), 1);
    assert_eq!(snapshot.tunnels[0].direction, "outbound");
    assert_eq!(snapshot.tunnels[0].hops, 2);
    assert_eq!(snapshot.services.len(), 1);
    assert_eq!(snapshot.services[0].name, "SOCKS");
    assert_eq!(snapshot.services[0].listen, "127.0.0.1:4447");
    assert_eq!(snapshot.services[0].acl, "local service");
    assert!(snapshot.geoip.configured);
    assert!(snapshot.geoip.loaded);
    assert_eq!(snapshot.geoip.prefixes, 10);
    assert_eq!(snapshot.geoip.countries, 2);
    assert_eq!(snapshot.geoip.message, "Offline GeoIP dataset loaded");
    let logs = client.logs_tail(10, Some("warn")).unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[0].time, 55);
    assert_eq!(logs[0].message, "reloaded \"ok\"");
    assert_eq!(logs[1].source, "router");
    assert!(client.logs_tail(0, None).is_err());
    assert!(client.logs_tail(1, Some("trace")).is_err());
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_sends_service_add_and_remove_actions() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-svc-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            requests.push(input);
            stream
                .write_all(br#"{"id":11,"result":{"Accepted":true},"error":null}"#)
                .unwrap();
        }
        requests
    });
    let client = DaemonClient::new(&path);
    client
        .add_service(
            "udp",
            "dns",
            "127.0.0.1:5353",
            "abcdef.b32.i2p",
            53,
            0,
            &[],
            "",
        )
        .unwrap();
    client.remove_service("udp", "UDP forward 1").unwrap();
    let requests = server.join().unwrap();
    assert!(requests[0].contains(r#""Action":"add""#), "{}", requests[0]);
    assert!(requests[0].contains(r#""Kind":"udp""#), "{}", requests[0]);
    assert!(
        requests[0].contains(r#""TargetPort":53"#),
        "{}",
        requests[0]
    );
    assert!(
        requests[0].contains(r#""MaxConnections":0"#),
        "{}",
        requests[0]
    );
    assert!(
        requests[0].contains(r#""AllowedPeers":[]"#),
        "{}",
        requests[0]
    );
    assert!(
        requests[0].contains(r#""LocalDestination":"""#),
        "{}",
        requests[0]
    );
    assert!(
        requests[1].contains(r#""Action":"remove""#),
        "{}",
        requests[1]
    );
    assert!(requests[1].contains("UDP forward 1"), "{}", requests[1]);
    assert!(
        client
            .add_service("udp", "", "bad\n", "", 0, 0, &[], "")
            .is_err()
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_validates_and_applies_config_changes() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-cfg2-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for index in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            requests.push(input);
            if index == 0 {
                stream
                    .write_all(
                        br#"{"id":13,"result":{"Valid":true,"RestartRequired":false,"Changed":["bandwidth","log_level"],"Message":"valid configuration"},"error":null}"#,
                    )
                    .unwrap();
            } else {
                stream
                    .write_all(br#"{"id":14,"result":{"Accepted":true},"error":null}"#)
                    .unwrap();
            }
        }
        requests
    });
    let client = DaemonClient::new(&path);
    let update = ConfigUpdate {
        bandwidth_kbps: 256,
        log_level: "debug".into(),
        share: 50,
        ntp_enabled: true,
        ntp_interval_hours: 24,
        ntp_servers: vec![
            "127.0.0.2:123".into(),
            "127.0.0.3:123".into(),
            "127.0.0.4:123".into(),
        ],
        port: 4567,
        ipv4: true,
        ipv6: false,
        nat: true,
        upnp_enabled: true,
        upnp_name: "Ghosts-I2P Test".into(),
        host: "8.8.8.8".into(),
        ntcp2_enabled: true,
        ntcp2_published: true,
        ntcp2_port: 14567,
        ssu2_enabled: true,
        ssu2_published: true,
        ssu2_port: 14568,
        addressbook_enabled: true,
        sam_enabled: true,
        sam_address: "127.0.0.2".into(),
        sam_port: 7657,
        sam_udp_port: 7658,
        bob_enabled: true,
        bob_address: "127.0.0.3".into(),
        bob_port: 2828,
        i2cp_enabled: true,
        i2cp_address: "127.0.0.4".into(),
        i2cp_port: 7655,
        persist_profiles: false,
        persist_addressbook: true,
        persist_netdb_interval_seconds: 30,
        trust_enabled: true,
        trust_hidden: false,
        trust_routers: vec!["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into()],
        family: "myfamily".into(),
        trust_family: "family-a, family-b".into(),
        notransit: true,
        max_transit_tunnels: 64,
        i2pcontrol_enabled: false,
        i2pcontrol_address: "127.0.0.1".into(),
        i2pcontrol_port: 7650,
        i2pcontrol_cert: "i2pcontrol.crt.pem".into(),
        i2pcontrol_key: "i2pcontrol.key.pem".into(),
        certs_dir: String::new(),
        httpproxy_enabled: false,
        httpproxy_address: "127.0.0.1".into(),
        httpproxy_port: 4444,
        socksproxy_enabled: false,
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
        http_password: "console-secret".into(),
        i2pcontrol_password: "control-secret".into(),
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
    };
    let debug = format!("{update:?}");
    assert!(debug.contains("<redacted>"), "{debug}");
    assert!(!debug.contains("console-secret"), "{debug}");
    assert!(!debug.contains("control-secret"), "{debug}");
    let validation = client.config_validate(&update).unwrap();
    assert!(validation.valid);
    assert!(!validation.restart_required);
    assert_eq!(validation.changed, vec!["bandwidth", "log_level"]);
    assert_eq!(validation.message, "valid configuration");
    client.config_apply(&update).unwrap();
    let requests = server.join().unwrap();
    assert!(requests[0].contains("ConfigValidate"), "{}", requests[0]);
    assert!(
        requests[0].contains(r#""BandwidthKbps":256"#),
        "{}",
        requests[0]
    );
    assert!(
        requests[0].contains(r#""NtpServers":["127.0.0.2:123","127.0.0.3:123","127.0.0.4:123"]"#),
        "{}",
        requests[0]
    );
    assert!(requests[0].contains(r#""Port":4567"#), "{}", requests[0]);
    assert!(requests[0].contains(r#""Ipv4":true"#), "{}", requests[0]);
    assert!(requests[0].contains(r#""Ipv6":false"#), "{}", requests[0]);
    for expected in [
        r#""Nat":true"#,
        r#""UpnpEnabled":true"#,
        r#""UpnpName":"Ghosts-I2P Test""#,
        r#""Host":"8.8.8.8""#,
        r#""Ntcp2Port":14567"#,
        r#""Ssu2Port":14568"#,
        r#""SamAddress":"127.0.0.2""#,
        r#""SamPortUdp":7658"#,
        r#""BobAddress":"127.0.0.3""#,
        r#""I2cpPort":7655"#,
        r#""PersistProfiles":false"#,
        r#""PersistAddressbook":true"#,
        r#""PersistNetdbIntervalSeconds":30"#,
        r#""TrustEnabled":true"#,
        r#""TrustHidden":false"#,
        r#""TrustRouters":["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="]"#,
        r#""Family":"myfamily""#,
        r#""TrustFamily":"family-a, family-b""#,
        r#""Notransit":true"#,
        r#""MaxTransitTunnels":64"#,
        r#""I2pControlEnabled":false"#,
        r#""I2pControlAddress":"127.0.0.1""#,
        r#""I2pControlPort":7650"#,
        r#""I2pControlCert":"i2pcontrol.crt.pem""#,
        r#""I2pControlKey":"i2pcontrol.key.pem""#,
        r#""CertsDir":"""#,
        r#""HttpProxyEnabled":false"#,
        r#""HttpProxyAddress":"127.0.0.1""#,
        r#""HttpProxyPort":4444"#,
        r#""SocksProxyEnabled":false"#,
        r#""SocksProxyAddress":"127.0.0.1""#,
        r#""SocksProxyPort":4447"#,
        r#""HttpEnabled":false"#,
        r#""HttpAddress":"127.0.0.1""#,
        r#""HttpPort":7070"#,
        r#""HttpAuth":false"#,
        r#""HttpUser":"i2pd""#,
        r#""HttpStrictHeaders":true"#,
        r#""HttpHostname":"localhost""#,
        r#""HttpWebroot":"/""#,
        r#""HttpLang":"english""#,
        r#""HttpShowTotalTcsr":false"#,
        r#""HttpTheme":"light""#,
        r#""HttpPassword":"console-secret""#,
        r#""I2pControlPassword":"control-secret""#,
        r#""ExploratoryOutboundLength":2"#,
        r#""ExploratoryOutboundQuantity":3"#,
        r#""ExploratoryInboundLength":2"#,
        r#""ExploratoryInboundQuantity":3"#,
        r#""HttpProxyInboundLength":3"#,
        r#""HttpProxyOutboundLength":3"#,
        r#""HttpProxyInboundQuantity":5"#,
        r#""HttpProxyOutboundQuantity":5"#,
        r#""HttpProxyProfile":1"#,
        r#""HttpProxyMaxWindow":512"#,
        r#""HttpProxyCloseIdleMs":0"#,
        r#""HttpProxyNewDestOnResume":false"#,
        r#""SocksProxyInboundLength":3"#,
        r#""SocksProxyOutboundLength":3"#,
        r#""SocksProxyInboundQuantity":5"#,
        r#""SocksProxyOutboundQuantity":5"#,
        r#""SocksProxyProfile":1"#,
        r#""SocksProxyMaxWindow":512"#,
        r#""SocksProxyCloseIdleMs":0"#,
        r#""SocksProxyNewDestOnResume":false"#,
        r#""SharedDestInboundLength":3"#,
        r#""SharedDestOutboundLength":3"#,
        r#""SharedDestInboundQuantity":3"#,
        r#""SharedDestOutboundQuantity":3"#,
        r#""SharedDestProfile":2"#,
    ] {
        assert!(
            requests[0].contains(expected),
            "missing {expected}: {}",
            requests[0]
        );
    }
    assert!(requests[1].contains("ConfigApply"), "{}", requests[1]);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_sends_destination_actions() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-dest-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            requests.push(input);
            stream
                .write_all(br#"{"id":15,"result":{"Accepted":true},"error":null}"#)
                .unwrap();
        }
        requests
    });
    let client = DaemonClient::new(&path);
    client.create_destination().unwrap();
    client.publish_destination("site.i2p").unwrap();
    client.remove_destination("site.i2p").unwrap();
    let requests = server.join().unwrap();
    assert!(
        requests[0].contains(r#""Action":"create""#),
        "{}",
        requests[0]
    );
    assert!(
        requests[1].contains(r#""Action":"publish""#),
        "{}",
        requests[1]
    );
    assert!(
        requests[1].contains(r#""Destination":"site.i2p""#),
        "{}",
        requests[1]
    );
    assert!(
        requests[2].contains(r#""Action":"remove""#),
        "{}",
        requests[2]
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_sends_service_lifecycle_actions() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-svclife-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            requests.push(input);
            stream
                .write_all(br#"{"id":18,"result":{"Accepted":true},"error":null}"#)
                .unwrap();
        }
        requests
    });
    let client = DaemonClient::new(&path);
    client.stop_service("tcp-server", "web").unwrap();
    client.start_service("tcp-server", "web").unwrap();
    let peer = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".to_owned();
    client
        .update_service(
            "tcp-server",
            "web",
            "127.0.0.1:9001",
            "127.0.0.1",
            9002,
            12,
            &[peer],
            "site.i2p",
        )
        .unwrap();
    let requests = server.join().unwrap();
    assert!(
        requests[0].contains(r#""Action":"stop""#),
        "{}",
        requests[0]
    );
    assert!(
        requests[1].contains(r#""Action":"start""#),
        "{}",
        requests[1]
    );
    assert!(
        requests[2].contains(r#""Action":"update""#),
        "{}",
        requests[2]
    );
    assert!(
        requests[2].contains(r#""TargetPort":9002"#),
        "{}",
        requests[2]
    );
    assert!(
        requests[2].contains(r#""MaxConnections":12"#),
        "{}",
        requests[2]
    );
    assert!(
        requests[2].contains(r#""AllowedPeers":["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="]"#),
        "{}",
        requests[2]
    );
    assert!(
        requests[2].contains(r#""LocalDestination":"site.i2p""#),
        "{}",
        requests[2]
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_sends_tunnel_config_actions() {
    use ghosts_i2p_client::daemon_client::TunnelConfigUpdate;
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-tcfg-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            requests.push(input);
            stream
                .write_all(br#"{"id":21,"result":{"Accepted":true},"error":null}"#)
                .unwrap();
        }
        requests
    });
    let client = DaemonClient::new(&path);
    let peer = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".to_owned();
    let update = TunnelConfigUpdate {
        name: "srv".into(),
        kind: "server".into(),
        address: "127.0.0.1".into(),
        listen_port: 9001,
        endpoint: "127.0.0.1".into(),
        endpoint_port: 8080,
        keys: "server.keys".into(),
        accesslist: vec![peer],
        inbound_length: 2,
        outbound_length: 4,
        inbound_quantity: 3,
        outbound_quantity: 6,
        profile: 2,
        max_window: 256,
        close_idle_ms: 0,
        new_dest_on_resume: false,
        extra: "latency.min=10\nlatency.max=500".into(),
    };
    client.tunnel_config_add(&update).unwrap();
    client.tunnel_config_update(&update).unwrap();
    client.tunnel_config_remove("srv").unwrap();
    let requests = server.join().unwrap();
    assert!(requests[0].contains(r#""Action":"add""#), "{}", requests[0]);
    for expected in [
        r#""Name":"srv""#,
        r#""Kind":"server""#,
        r#""ListenPort":9001"#,
        r#""EndpointPort":8080"#,
        r#""Keys":"server.keys""#,
        r#""AccessList":["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="]"#,
        r#""InboundLength":2"#,
        r#""OutboundQuantity":6"#,
        r#""Profile":2"#,
        r#""MaxWindow":256"#,
        r#""Extra":"latency.min=10\nlatency.max=500""#,
    ] {
        assert!(
            requests[0].contains(expected),
            "missing {expected}: {}",
            requests[0]
        );
    }
    assert!(
        requests[1].contains(r#""Action":"update""#) && requests[1].contains(r#""Name":"srv""#),
        "{}",
        requests[1]
    );
    assert!(
        requests[2].contains(r#""Action":"remove""#) && requests[2].contains(r#""Name":"srv""#),
        "{}",
        requests[2]
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_sends_tunnel_rebuild_request() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-tun-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut input = String::new();
        stream.read_to_string(&mut input).unwrap();
        assert!(input.contains(r#""method":"Tunnels""#), "{input}");
        assert!(input.contains(r#""Action":"rebuild""#), "{input}");
        stream
            .write_all(br#"{"id":21,"result":{"Accepted":true},"error":null}"#)
            .unwrap();
    });
    let client = DaemonClient::new(&path);
    client.rebuild_tunnels().unwrap();
    server.join().unwrap();
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_sends_destination_withdraw_and_import_actions() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-dest2-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            requests.push(input);
            stream
                .write_all(br#"{"id":22,"result":{"Accepted":true},"error":null}"#)
                .unwrap();
        }
        requests
    });
    let client = DaemonClient::new(&path);
    client.withdraw_destination("site.i2p").unwrap();
    client
        .import_destination("/tmp/explicit-destination-key.dat")
        .unwrap();
    let requests = server.join().unwrap();
    assert!(
        requests[0].contains(r#""Action":"withdraw""#),
        "{}",
        requests[0]
    );
    assert!(
        requests[1].contains(r#""Action":"import""#),
        "{}",
        requests[1]
    );
    assert!(
        requests[1].contains(r#""Path":"/tmp/explicit-destination-key.dat""#),
        "{}",
        requests[1]
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_sends_peer_actions_and_rejects_bad_router_hashes() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-peers-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let router = "ab".repeat(32);
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            requests.push(input);
            if requests
                .last()
                .is_some_and(|request| request.contains(r#""Action":"list""#))
            {
                stream
                    .write_all(
                        br#"{"id":27,"result":{"Peers":[{"router":"ab","transport":"ntcp2","endpoint":"8.8.8.8:4567","country":"US","countryName":"United States","caps":"R","version":"0.9.71","addresses":2}]},"error":null}"#,
                    )
                    .unwrap();
            } else {
                stream
                    .write_all(br#"{"id":24,"result":{"Accepted":true},"error":null}"#)
                    .unwrap();
            }
        }
        requests
    });
    let client = DaemonClient::new(&path);
    client.disconnect_peer(&router).unwrap();
    client.connect_peer(&router).unwrap();
    client.reconnect_peer(&router).unwrap();
    let peers = client.list_peers().unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].caps, "R");
    assert_eq!(peers[0].version, "0.9.71");
    assert_eq!(peers[0].addresses, 2);
    let requests = server.join().unwrap();
    assert!(
        requests[0].contains(r#""Action":"disconnect""#),
        "{}",
        requests[0]
    );
    assert!(
        requests[1].contains(r#""Action":"connect""#),
        "{}",
        requests[1]
    );
    assert!(
        requests[2].contains(r#""Action":"reconnect""#),
        "{}",
        requests[2]
    );
    assert!(
        requests[3].contains(r#""Action":"list""#),
        "{}",
        requests[3]
    );
    assert!(requests[0].contains(&router), "{}", requests[0]);
    assert!(client.disconnect_peer("not-a-hash").is_err());
    assert!(client.connect_peer(&"zz".repeat(32)).is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_sends_lookup_actions_and_validates_keys() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-lookup-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let key = "ef".repeat(32);
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            requests.push(input);
            stream
                .write_all(br#"{"id":28,"result":{"Accepted":true},"error":null}"#)
                .unwrap();
        }
        requests
    });
    let client = DaemonClient::new(&path);
    client.lookup_router(&key).unwrap();
    client.lookup_leaseset(&key).unwrap();
    let requests = server.join().unwrap();
    assert!(
        requests[0].contains(r#""Kind":"router""#),
        "{}",
        requests[0]
    );
    assert!(
        requests[1].contains(r#""Kind":"leaseset""#),
        "{}",
        requests[1]
    );
    assert!(requests[0].contains(&key), "{}", requests[0]);
    assert!(client.lookup_router("bad").is_err());
    assert!(client.lookup_leaseset(&"zz".repeat(32)).is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_sends_reseed_import_and_validates_path() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-reseed-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut input = String::new();
        stream.read_to_string(&mut input).unwrap();
        stream
            .write_all(br#"{"id":30,"result":{"Accepted":true},"error":null}"#)
            .unwrap();
        input
    });
    let client = DaemonClient::new(&path);
    client.reseed_import("/tmp/operator.su3").unwrap();
    let request = server.join().unwrap();
    assert!(request.contains("Reseed"), "{request}");
    assert!(
        request.contains(r#""Path":"/tmp/operator.su3""#),
        "{request}"
    );
    assert!(client.reseed_import("relative.su3").is_err());
    assert!(client.reseed_import("/tmp/bad\npath").is_err());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn daemon_client_sends_geoip_load_and_clear_actions() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("ghosts-i2p-ui-geoip-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut input = String::new();
            stream.read_to_string(&mut input).unwrap();
            requests.push(input);
            stream
                .write_all(br#"{"id":24,"result":{"Accepted":true},"error":null}"#)
                .unwrap();
        }
        requests
    });
    let client = DaemonClient::new(&path);
    assert!(client.geoip_load("relative").is_err());
    client.geoip_load("/tmp/ghosts-i2p-geoip").unwrap();
    client.geoip_clear().unwrap();
    let requests = server.join().unwrap();
    assert!(
        requests[0].contains(r#""method":"GeoIp""#)
            && requests[0].contains(r#""Action":"load""#)
            && requests[0].contains(r#""Path":"/tmp/ghosts-i2p-geoip""#),
        "{}",
        requests[0]
    );
    assert!(
        requests[1].contains(r#""Action":"clear""#),
        "{}",
        requests[1]
    );
    let _ = std::fs::remove_file(&path);
}
