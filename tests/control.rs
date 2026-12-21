#[cfg(target_os = "linux")]
#[test]
fn control_auth_echo_tokens_limits_and_shutdown() {
    use ghosts_i2p::control::Control;
    let mut c = Control::new("secret");
    let req = br#"{"id":1,"method":"Echo","params":{"Echo":"hi"}}"#;
    assert!(
        String::from_utf8(c.handle(req, 10))
            .unwrap()
            .contains("Invalid or missing token")
    );
    let auth = br#"{"id":2,"method":"Authenticate","params":{"API":1,"Password":"wrong"}}"#;
    assert!(
        String::from_utf8(c.handle(auth, 10))
            .unwrap()
            .contains("Invalid password")
    );
    let auth = br#"{"id":3,"method":"Authenticate","params":{"API":1,"Password":"secret"}}"#;
    let text = String::from_utf8(c.handle(auth, 10)).unwrap();
    let token = text
        .split(r#""Token":""#)
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    assert_eq!(token.len(), 48);
    let echo = format!(r#"{{"id":4,"method":"Echo","params":{{"Token":"{token}","Echo":"hi"}}}}"#);
    let out = String::from_utf8(c.handle(echo.as_bytes(), 11)).unwrap();
    assert!(out.contains(r#""result":{"Result":"hi"}"#));
    // Expired token rejected after lifetime.
    assert!(
        String::from_utf8(c.handle(echo.as_bytes(), 10 + 601))
            .unwrap()
            .contains("Invalid or missing token")
    );
    // Oversized and malformed payloads fail safely.
    assert!(
        String::from_utf8(c.handle(&vec![b' '; 70_000], 12))
            .unwrap()
            .contains("Request too large")
    );
    assert!(
        String::from_utf8(c.handle(b"{bad", 12))
            .unwrap()
            .contains("Parse error")
    );
    // Password change invalidates existing tokens.
    let auth = br#"{"id":5,"method":"Authenticate","params":{"API":1,"Password":"secret"}}"#;
    let text = String::from_utf8(c.handle(auth, 20)).unwrap();
    let token = text
        .split(r#""Token":""#)
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    let change = format!(
        r#"{{"id":6,"method":"I2PControl","params":{{"Token":"{token}","i2pcontrol.password":"newpass"}}}}"#
    );
    assert!(
        String::from_utf8(c.handle(change.as_bytes(), 21))
            .unwrap()
            .contains(r#""error":null"#)
    );
    let echo = format!(r#"{{"id":7,"method":"Echo","params":{{"Token":"{token}","Echo":"hi"}}}}"#);
    assert!(
        String::from_utf8(c.handle(echo.as_bytes(), 22))
            .unwrap()
            .contains("Invalid or missing token")
    );
    // Shutdown sets flag with a valid token.
    let auth = br#"{"id":8,"method":"Authenticate","params":{"API":1,"Password":"newpass"}}"#;
    let text = String::from_utf8(c.handle(auth, 30)).unwrap();
    let token = text
        .split(r#""Token":""#)
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    let shut = format!(
        r#"{{"id":9,"method":"RouterManager","params":{{"Token":"{token}","Shutdown":null}}}}"#
    );
    assert!(
        String::from_utf8(c.handle(shut.as_bytes(), 31))
            .unwrap()
            .contains(r#""error":null"#)
    );
    assert!(c.shutdown_requested());
}

#[cfg(target_os = "linux")]
#[test]
fn local_control_requests_bypass_configured_network_password() {
    use ghosts_i2p::control::Control;
    let mut control = Control::new("control-secret");
    let echo = br#"{"id":1,"method":"Echo","params":{"Echo":"local"}}"#;
    assert!(
        String::from_utf8(control.handle(echo, 10))
            .unwrap()
            .contains("Invalid or missing token")
    );
    let response = String::from_utf8(control.handle_local(echo, 11)).unwrap();
    assert!(response.contains(r#""Result":"local""#), "{response}");
    // The network-facing path still requires authentication afterward.
    assert!(
        String::from_utf8(control.handle(echo, 12))
            .unwrap()
            .contains("Invalid or missing token")
    );
}

#[cfg(target_os = "linux")]
#[test]
fn control_runtime_status_reports_live_metrics() {
    use ghosts_i2p::control::{Control, RuntimeStats};
    let mut control = Control::local();
    control.set_router_info("0.1.0-dev", "live", 77);
    control.set_runtime_stats(RuntimeStats {
        peers: 3,
        ntcp_connections: 2,
        outbound_tunnels: 1,
        outbound_tunnel_pending: 2,
        inbound_tunnels: 1,
        inbound_tunnel_pending: 1,
        transit_tunnels: 7,
        netdb_routers: 9,
        streams: 4,
        client_connections: 5,
        client_listeners: 2,
        descriptor_bytes: 1234,
        network: 2,
        socks: true,
        http_proxy: true,
        sam: true,
        i2cp: false,
        tcp_client_forwards: 1,
        tcp_server_forwards: 2,
        udp_forwarders: 3,
        address_book_entries: 4,
        ssu2_enabled: true,
        floodfill: true,
        netdb_floodfills: 2,
        netdb_leasesets: 3,
        floodfill_records: 3,
        floodfill_forwarded: 4,
        floodfill_lookups: 5,
        floodfill_rate_limited: 1,
    });
    let out =
        String::from_utf8(control.handle(br#"{"id":1,"method":"RuntimeStatus","params":{}}"#, 100))
            .unwrap();
    for expected in [
        r#""Status":"live""#,
        r#""Uptime":77"#,
        r#""Network":2"#,
        r#""DescriptorBytes":1234"#,
        r#""Peers":3"#,
        r#""NtcpConnections":2"#,
        r#""OutboundTunnels":1"#,
        r#""OutboundTunnelPending":2"#,
        r#""InboundTunnels":1"#,
        r#""InboundTunnelPending":1"#,
        r#""NetDbRouters":9"#,
        r#""Streams":4"#,
        r#""ClientConnections":5"#,
        r#""ClientListeners":2"#,
        r#""Socks":true"#,
        r#""HttpProxy":true"#,
        r#""Sam":true"#,
        r#""I2cp":false"#,
        r#""TcpClientForwards":1"#,
        r#""TcpServerForwards":2"#,
        r#""UdpForwarders":3"#,
        r#""AddressBookEntries":4"#,
        r#""Ssu2":true"#,
        r#""Floodfill":true"#,
        r#""NetDbFloodfills":2"#,
        r#""NetDbLeaseSets":3"#,
        r#""FloodfillRecords":3"#,
        r#""FloodfillForwarded":4"#,
        r#""FloodfillLookups":5"#,
        r#""FloodfillRateLimited":1"#,
        r#""TransitTunnels":7"#,
    ] {
        assert!(out.contains(expected), "missing {expected} in {out}");
    }
    assert!(out.contains(r#""error":null"#));
}

#[cfg(target_os = "linux")]
#[test]
fn control_reference_method_matrix_and_live_bandwidth_update() {
    use ghosts_i2p::control::{Control, RuntimeStats};
    let mut control = Control::local();
    control.set_router_info("0.1.0-dev", "live", 12);
    control.set_runtime_stats(RuntimeStats {
        socks: true,
        http_proxy: false,
        sam: true,
        i2cp: true,
        tcp_client_forwards: 1,
        tcp_server_forwards: 2,
        ..RuntimeStats::default()
    });
    let info = String::from_utf8(control.handle(
        br#"{"id":1,"method":"RouterInfo","params":{"i2p.router.uptime":null}}"#,
        10,
    ))
    .unwrap();
    for expected in [
        r#""i2p.router.version":"0.1.0-dev""#,
        r#""i2p.router.uptime":12000"#,
        r#""i2p.router.net.bw.in":0"#,
    ] {
        assert!(info.contains(expected), "missing {expected} in {info}");
    }
    let set = String::from_utf8(control.handle(
        br#"{"id":2,"method":"NetworkSetting","params":{"i2p.router.net.bw.in":128}}"#,
        11,
    ))
    .unwrap();
    assert!(set.contains(r#""i2p.router.net.bw.in":128"#), "{set}");
    assert_eq!(control.bandwidth_kbps(), 128);
    assert_eq!(control.take_bandwidth_update(), Some(128));
    assert_eq!(control.take_bandwidth_update(), None);
    let services = String::from_utf8(control.handle(
        br#"{"id":3,"method":"ClientServicesInfo","params":{"SOCKS":null}}"#,
        12,
    ))
    .unwrap();
    assert!(
        services.contains(r#""SOCKS":{"enabled":true}"#),
        "{services}"
    );
    assert!(
        services.contains(r#""HTTPProxy":{"enabled":false}"#),
        "{services}"
    );
    assert!(
        services.contains(r#""I2PTunnel":{"client":1,"server":2}"#),
        "{services}"
    );
    let dest = String::from_utf8(control.handle(
        br#"{"id":4,"method":"LocalDestinationInfo","params":{"destination":"x"}}"#,
        13,
    ))
    .unwrap();
    assert!(dest.contains("destination not found"), "{dest}");
    control.set_local_destinations(vec![ghosts_i2p::control::LocalDestinationStatus {
        address: "abcd.b32.i2p".into(),
        aliases: vec!["abcd.b32.i2p".into(), "site.i2p".into()],
        transient: false,
        leasesets: vec![ghosts_i2p::control::LeaseSetStatus {
            address: "abcd.b32.i2p".into(),
            store_type: 3,
            enc_type: 4,
        }],
        streams: vec![ghosts_i2p::control::StreamStatus {
            id: 7,
            destination: "remote.b32.i2p".into(),
            sent: 10,
            received: 20,
        }],
    }]);
    let dest = String::from_utf8(control.handle(
        br#"{"id":4,"method":"LocalDestinationInfo","params":{"destination":"site.i2p"}}"#,
        13,
    ))
    .unwrap();
    assert!(dest.contains(r#""destination":"abcd.b32.i2p""#), "{dest}");
    assert!(dest.contains(r#""transient":false"#), "{dest}");
    assert!(
        dest.contains(r#""leasesets":[{"address":"abcd.b32.i2p","type":3,"encType":4}]"#),
        "{dest}"
    );
    assert!(
        dest.contains(
            r#""streams":[{"id":7,"destination":"remote.b32.i2p","sent":10,"received":20}]"#
        ),
        "{dest}"
    );
    let graceful = String::from_utf8(control.handle(
        br#"{"id":5,"method":"RouterManager","params":{"ShutdownGraceful":null}}"#,
        14,
    ))
    .unwrap();
    assert!(graceful.contains(r#""error":null"#));
    assert!(control.shutdown_requested());
    let bad = String::from_utf8(control.handle(
        br#"{"id":6,"method":"NetworkSetting","params":{"i2p.router.net.bw.in":0}}"#,
        15,
    ))
    .unwrap();
    assert!(bad.contains("Invalid bandwidth limit"));
}

#[cfg(target_os = "linux")]
#[test]
fn control_config_snapshot_and_reload_request_are_bounded() {
    use ghosts_i2p::control::{ConfigView, Control};
    let mut control = Control::local();
    control.set_config_snapshot(ConfigView {
        bandwidth_kbps: 64,
        log_level: "warn".into(),
        share: 100,
        ntp_enabled: false,
        ntp_interval_hours: 72,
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
        persist_profiles: true,
        persist_addressbook: true,
        persist_netdb_interval_seconds: 60,
        trust_enabled: false,
        trust_hidden: false,
        trust_routers: vec![],
        family: String::new(),
        trust_family: String::new(),
        notransit: false,
        max_transit_tunnels: 25000,
        ntp_from_peers: true,
        addressbook_enabled: true,
        httpproxy_enabled: false,
        socksproxy_enabled: false,
        http_enabled: false,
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
        i2pcontrol_enabled: true,
        precomputation_elgamal: false,
        floodfill: true,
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
        i2pcontrol_address: "127.0.0.1".into(),
        i2pcontrol_port: 7650,
        i2pcontrol_cert: "i2pcontrol.crt.pem".into(),
        i2pcontrol_key: "i2pcontrol.key.pem".into(),
        certs_dir: String::new(),
        httpproxy_address: "127.0.0.1".into(),
        httpproxy_port: 4444,
        socksproxy_address: "127.0.0.1".into(),
        socksproxy_port: 4447,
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
    });
    let out =
        String::from_utf8(control.handle(br#"{"id":1,"method":"ConfigGet","params":{}}"#, 10))
            .unwrap();
    assert!(out.contains(r#""BandwidthKbps":64"#), "{out}");
    assert!(out.contains(r#""LogLevel":"warn""#), "{out}");
    assert!(out.contains(r#""ConfigPathConfigured":true"#), "{out}");
    assert!(out.contains(r#""NtpServers":["127.0.0.2:123"]"#), "{out}");
    assert!(out.contains(r#""Family":"""#), "{out}");
    assert!(out.contains(r#""TrustFamily":"""#), "{out}");
    assert!(out.contains(r#""LastReload":null"#), "{out}");
    for expected in [
        r#""SharedDestProfile":2,"ConfigPathConfigured":true"#,
        r#""NtpFromPeers":true"#,
        r#""AddressbookEnabled":true"#,
        r#""HttpProxyEnabled":false"#,
        r#""SocksProxyEnabled":false"#,
        r#""HttpEnabled":false"#,
        r#""SamEnabled":true"#,
        r#""I2cpEnabled":false"#,
        r#""I2pControlEnabled":true"#,
        r#""PrecomputationElgamal":false"#,
        r#""Floodfill":true"#,
        r#""I2pControlAddress":"127.0.0.1""#,
        r#""I2pControlPort":7650"#,
        r#""I2pControlCert":"i2pcontrol.crt.pem""#,
        r#""I2pControlKey":"i2pcontrol.key.pem""#,
        r#""CertsDir":"""#,
        r#""ExploratoryOutboundLength":2"#,
        r#""ExploratoryOutboundQuantity":3"#,
        r#""HttpProxyInboundLength":3"#,
        r#""HttpProxyOutboundQuantity":5"#,
        r#""HttpProxyProfile":1"#,
        r#""HttpProxyMaxWindow":512"#,
        r#""HttpProxyCloseIdleMs":0"#,
        r#""HttpProxyNewDestOnResume":false"#,
        r#""SocksProxyInboundLength":3"#,
        r#""SocksProxyOutboundQuantity":5"#,
        r#""SocksProxyProfile":1"#,
        r#""SocksProxyMaxWindow":512"#,
        r#""SocksProxyCloseIdleMs":0"#,
        r#""SocksProxyNewDestOnResume":false"#,
        r#""SharedDestInboundLength":3"#,
        r#""SharedDestOutboundQuantity":3"#,
        r#""SharedDestProfile":2"#,
    ] {
        assert!(out.contains(expected), "missing {expected} in {out}");
    }
    let reload = String::from_utf8(control.handle(
        br#"{"id":2,"method":"RouterManager","params":{"Reload":null}}"#,
        11,
    ))
    .unwrap();
    assert!(reload.contains(r#""ReloadRequested":true"#), "{reload}");
    assert!(control.take_reload_request());
    assert!(!control.take_reload_request());
    control.set_reload_result(Err("configuration change requires restart".into()));
    let out =
        String::from_utf8(control.handle(br#"{"id":3,"method":"ConfigGet","params":{}}"#, 12))
            .unwrap();
    assert!(
        out.contains(
            r#""LastReload":{"ok":false,"message":"configuration change requires restart"}"#
        ),
        "{out}"
    );
    let bad = String::from_utf8(control.handle(
        br#"{"id":4,"method":"RouterManager","params":{"Reload":1}}"#,
        13,
    ))
    .unwrap();
    assert!(bad.contains("Reload takes no value"), "{bad}");
    let restart = String::from_utf8(control.handle(
        br#"{"id":5,"method":"RouterManager","params":{"Restart":null}}"#,
        14,
    ))
    .unwrap();
    assert!(restart.contains(r#""error":null"#), "{restart}");
    assert!(control.restart_requested());
    assert!(!control.shutdown_requested());
    let bad_restart = String::from_utf8(control.handle(
        br#"{"id":6,"method":"RouterManager","params":{"RestartGraceful":1}}"#,
        15,
    ))
    .unwrap();
    assert!(
        bad_restart.contains("Restart takes no value"),
        "{bad_restart}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn control_log_threshold_suppresses_lower_levels() {
    use ghosts_i2p::control::{ConfigView, Control};
    let mut control = Control::local();
    control.set_config_snapshot(ConfigView {
        log_level: "warn".into(),
        ..ConfigView::default()
    });
    control.push_log(1, "info", "router", "hidden info");
    control.push_log(2, "warn", "router", "visible warning");
    control.push_log(3, "error", "router", "visible error");
    let out = String::from_utf8(
        control.handle(br#"{"id":1,"method":"LogsTail","params":{"Limit":10}}"#, 10),
    )
    .unwrap();
    assert!(!out.contains("hidden info"), "{out}");
    assert!(out.contains("visible warning"), "{out}");
    assert!(out.contains("visible error"), "{out}");
}

#[cfg(target_os = "linux")]
#[test]
fn control_state_snapshot_revision_sections_and_bounds() {
    use ghosts_i2p::control::{
        ConfigView, Control, LocalDestinationStatus, MAX_LOG_ENTRIES, MAX_SNAPSHOT_PEERS,
        PeerStatus, RuntimeStats, ServiceStatus, TunnelStatus,
    };
    let mut control = Control::local();
    control.set_router_info("0.2.0", "live", 9);
    control.set_runtime_stats(RuntimeStats {
        peers: 2,
        ntcp_connections: 1,
        outbound_tunnels: 1,
        outbound_tunnel_pending: 1,
        inbound_tunnels: 1,
        inbound_tunnel_pending: 0,
        netdb_routers: 6,
        streams: 1,
        socks: true,
        ssu2_enabled: true,
        ..RuntimeStats::default()
    });
    control.set_config_snapshot(ConfigView {
        bandwidth_kbps: 96,
        log_level: "info".into(),
        share: 80,
        ntp_enabled: false,
        ntp_interval_hours: 72,
        ntp_servers: vec![],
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
        persist_profiles: true,
        persist_addressbook: true,
        persist_netdb_interval_seconds: 60,
        trust_enabled: false,
        trust_hidden: false,
        trust_routers: vec![],
        family: String::new(),
        trust_family: String::new(),
        notransit: false,
        max_transit_tunnels: 25000,
        ntp_from_peers: false,
        addressbook_enabled: false,
        httpproxy_enabled: false,
        socksproxy_enabled: false,
        http_enabled: false,
        sam_enabled: false,
        sam_address: "127.0.0.1".into(),
        sam_port: 7656,
        sam_udp_port: 0,
        bob_enabled: false,
        bob_address: "127.0.0.1".into(),
        bob_port: 2827,
        i2cp_enabled: false,
        i2cp_address: "127.0.0.1".into(),
        i2cp_port: 7654,
        i2pcontrol_enabled: false,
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
        i2pcontrol_address: "127.0.0.1".into(),
        i2pcontrol_port: 7650,
        i2pcontrol_cert: "i2pcontrol.crt.pem".into(),
        i2pcontrol_key: "i2pcontrol.key.pem".into(),
        certs_dir: String::new(),
        httpproxy_address: "127.0.0.1".into(),
        httpproxy_port: 4444,
        socksproxy_address: "127.0.0.1".into(),
        socksproxy_port: 4447,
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
    });
    control.set_local_destinations(vec![LocalDestinationStatus {
        address: "site.i2p".into(),
        aliases: vec!["site.i2p".into()],
        transient: true,
        ..LocalDestinationStatus::default()
    }]);
    control.set_peer_statuses(vec![PeerStatus {
        router: "aa".into(),
        transport: "ssu2".into(),
        endpoint: "192.0.2.1:1234".into(),
        country: "US".into(),
        country_name: "United States".into(),
        caps: "R".into(),
        version: "0.9.71".into(),
        addresses: 2,
    }]);
    control.set_geoip_status(ghosts_i2p::control::GeoIpView {
        configured: true,
        loaded: true,
        prefixes: 10,
        countries: 2,
        message: "Offline GeoIP dataset loaded".into(),
    });
    control.set_service_statuses(vec![ServiceStatus {
        name: "SOCKS".into(),
        kind: "socks".into(),
        enabled: true,
        listen: "127.0.0.1:4447".into(),
        local_destination: "site.i2p".into(),
        target: String::new(),
        acl: "local service".into(),
        max_connections: 0,
        allowed_peers: Vec::new(),
    }]);
    control.set_tunnel_status(TunnelStatus {
        outbound: 1,
        outbound_pending: 1,
        inbound: 1,
        inbound_pending: 0,
    });
    control.push_log(100, "info", "router", "live runtime started");
    let revision = control.revision();
    let snapshot =
        String::from_utf8(control.handle(br#"{"id":1,"method":"StateSnapshot","params":{}}"#, 100))
            .unwrap();
    for expected in [
        format!(r#""Revision":{revision}"#),
        r#""Version":"0.2.0""#.to_owned(),
        r#""Status":"live""#.to_owned(),
        r#""OutboundTunnelPending":1"#.to_owned(),
        r#""DestinationList":[{"address":"site.i2p""#.to_owned(),
        r#""transient":true"#.to_owned(),
        r#""PeerList":[{"router":"aa","transport":"ssu2","endpoint":"192.0.2.1:1234","country":"US","countryName":"United States","caps":"R","version":"0.9.71","addresses":2}]"#.to_owned(),
        r#""ServiceList":[{"name":"SOCKS","kind":"socks","enabled":true,"listen":"127.0.0.1:4447","localDestination":"site.i2p","target":"","acl":"local service","maxConnections":0,"allowedPeers":[]}]"#.to_owned(),
        r#""TunnelList":{"Outbound":1,"OutboundPending":1,"Inbound":1,"InboundPending":0}"#.to_owned(),
        r#""GeoIP":{"Configured":true,"Loaded":true,"Prefixes":10,"Countries":2,"Message":"Offline GeoIP dataset loaded"}"#.to_owned(),
        r#""Logs":[{"time":100,"level":"info","source":"router","message":"live runtime started"}]"#.to_owned(),
    ] {
        assert!(snapshot.contains(&expected), "missing {expected} in {snapshot}");
    }
    let geoip =
        String::from_utf8(control.handle(br#"{"id":9,"method":"GeoIPStatus","params":{}}"#, 100))
            .unwrap();
    assert!(geoip.contains(r#""Loaded":true"#), "{geoip}");
    assert!(geoip.contains(r#""Prefixes":10"#), "{geoip}");
    let since = format!(r#"{{"id":2,"method":"StateSnapshot","params":{{"Since":{revision}}}}}"#);
    let unchanged = String::from_utf8(control.handle(since.as_bytes(), 101)).unwrap();
    assert!(unchanged.contains(r#""Unchanged":true"#), "{unchanged}");
    let future = String::from_utf8(control.handle(
        br#"{"id":3,"method":"StateSnapshot","params":{"Since":99999}}"#,
        101,
    ))
    .unwrap();
    assert!(future.contains("Revision is in the future"), "{future}");
    let bad = String::from_utf8(control.handle(
        br#"{"id":4,"method":"StateSnapshot","params":{"Since":"bad"}}"#,
        101,
    ))
    .unwrap();
    assert!(bad.contains("Invalid revision"), "{bad}");

    // Mutation advances the monotonic revision; oversized peer/log sets stay bounded.
    control.set_peer_statuses(
        (0..MAX_SNAPSHOT_PEERS + 10)
            .map(|i| PeerStatus {
                router: format!("{i:04}"),
                transport: "ntcp2".into(),
                endpoint: format!("192.0.2.{i}:1000"),
                country: "Unknown".into(),
                country_name: "Unknown".into(),
                caps: String::new(),
                version: String::new(),
                addresses: 0,
            })
            .collect(),
    );
    assert!(control.revision() > revision);
    for i in 0..MAX_LOG_ENTRIES + 5 {
        control.push_log(i as u64, "warn", "test", format!("entry {i}"));
    }
    let snapshot =
        String::from_utf8(control.handle(br#"{"id":5,"method":"StateSnapshot","params":{}}"#, 200))
            .unwrap();
    assert_eq!(
        snapshot.matches(r#""transport":"ntcp2""#).count(),
        MAX_SNAPSHOT_PEERS
    );
    assert!(snapshot.contains(r#""LogsDropped":6"#), "{snapshot}");
    let logs = String::from_utf8(control.handle(
        br#"{"id":6,"method":"LogsTail","params":{"Limit":2,"Level":"warn"}}"#,
        200,
    ))
    .unwrap();
    assert!(logs.contains("entry 260"), "{logs}");
    assert!(logs.contains("entry 259"), "{logs}");
    assert!(!logs.contains("entry 258"), "{logs}");
    assert!(logs.contains(r#""Dropped":6"#), "{logs}");
    let bad_limit = String::from_utf8(
        control.handle(br#"{"id":7,"method":"LogsTail","params":{"Limit":0}}"#, 200),
    )
    .unwrap();
    assert!(bad_limit.contains("Invalid log limit"), "{bad_limit}");
    let bad_level = String::from_utf8(control.handle(
        br#"{"id":8,"method":"LogsTail","params":{"Level":"trace"}}"#,
        200,
    ))
    .unwrap();
    assert!(bad_level.contains("Invalid log level"), "{bad_level}");
}

#[cfg(target_os = "linux")]
#[test]
fn control_client_services_actions_validate_and_queue() {
    use ghosts_i2p::control::{Control, ServiceAction};
    let mut control = Control::local();
    let list =
        String::from_utf8(control.handle(br#"{"id":1,"method":"ClientServices","params":{}}"#, 10))
            .unwrap();
    assert!(list.contains(r#""Services":[]"#), "{list}");
    let bad_kind = String::from_utf8(control.handle(
        br#"{"id":2,"method":"ClientServices","params":{"Action":"add","Kind":"telnet","Listen":"127.0.0.1:1"}}"#,
        10,
    ))
    .unwrap();
    assert!(bad_kind.contains("Unsupported service kind"), "{bad_kind}");
    let bad_listen = String::from_utf8(control.handle(
        br#"{"id":3,"method":"ClientServices","params":{"Action":"add","Kind":"socks","Listen":"bad"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        bad_listen.contains("Invalid Listen address"),
        "{bad_listen}"
    );
    let add = String::from_utf8(control.handle(
        br#"{"id":4,"method":"ClientServices","params":{"Action":"add","Kind":"SOCKS","Listen":"127.0.0.1:0"}}"#,
        10,
    ))
    .unwrap();
    assert!(add.contains(r#""Accepted":true"#), "{add}");
    assert_eq!(
        control.take_service_actions(),
        vec![ServiceAction::Add {
            kind: "socks".into(),
            name: String::new(),
            listen: "127.0.0.1:0".into(),
            target: String::new(),
            target_port: 0,
            max_connections: 0,
            allowed_peers: None,
            local_destination: None,
        }]
    );
    let missing_target = String::from_utf8(control.handle(
        br#"{"id":5,"method":"ClientServices","params":{"Action":"add","Kind":"udp","Listen":"127.0.0.1:5353","TargetPort":53}}"#,
        10,
    ))
    .unwrap();
    assert!(
        missing_target.contains("Target is required"),
        "{missing_target}"
    );
    let remove = String::from_utf8(control.handle(
        br#"{"id":6,"method":"ClientServices","params":{"Action":"remove","Kind":"tcp-server","Name":"web"}}"#,
        10,
    ))
    .unwrap();
    assert!(remove.contains(r#""Accepted":true"#), "{remove}");
    assert_eq!(
        control.take_service_actions(),
        vec![ServiceAction::Remove {
            kind: "tcp-server".into(),
            name: "web".into(),
        }]
    );
    let bad_action = String::from_utf8(control.handle(
        br#"{"id":7,"method":"ClientServices","params":{"Action":"restart","Kind":"socks"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        bad_action.contains("Unsupported service action"),
        "{bad_action}"
    );
    let tcp_add = String::from_utf8(control.handle(
        br#"{"id":8,"method":"ClientServices","params":{"Action":"add","Kind":"tcp-client","Name":"web","Listen":"127.0.0.1:9001","Target":"site.i2p","TargetPort":80,"MaxConnections":32}}"#,
        10,
    ))
    .unwrap();
    assert!(tcp_add.contains(r#""Accepted":true"#), "{tcp_add}");
    assert_eq!(
        control.take_service_actions(),
        vec![ServiceAction::Add {
            kind: "tcp-client".into(),
            name: "web".into(),
            listen: "127.0.0.1:9001".into(),
            target: "site.i2p".into(),
            target_port: 80,
            max_connections: 32,
            allowed_peers: None,
            local_destination: None,
        }]
    );
    let peer = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    let acl_add = String::from_utf8(control.handle(
        br#"{"id":11,"method":"ClientServices","params":{"Action":"add","Kind":"tcp-server","Name":"web2","Listen":"127.0.0.1:9002","Target":"127.0.0.1","TargetPort":80,"AllowedPeers":["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="],"LocalDestination":"site.i2p"}}"#,
        10,
    ))
    .unwrap();
    assert!(acl_add.contains(r#""Accepted":true"#), "{acl_add}");
    assert_eq!(
        control.take_service_actions(),
        vec![ServiceAction::Add {
            kind: "tcp-server".into(),
            name: "web2".into(),
            listen: "127.0.0.1:9002".into(),
            target: "127.0.0.1".into(),
            target_port: 80,
            max_connections: 0,
            allowed_peers: Some(vec![peer.into()]),
            local_destination: Some("site.i2p".into()),
        }]
    );
    let acl_kind = String::from_utf8(control.handle(
        br#"{"id":12,"method":"ClientServices","params":{"Action":"add","Kind":"tcp-client","Name":"web","Listen":"127.0.0.1:9001","Target":"site.i2p","TargetPort":80,"AllowedPeers":["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="]}}"#,
        10,
    ))
    .unwrap();
    assert!(
        acl_kind.contains("AllowedPeers requires tcp-server"),
        "{acl_kind}"
    );
    let acl_bad = String::from_utf8(control.handle(
        br#"{"id":13,"method":"ClientServices","params":{"Action":"add","Kind":"tcp-server","Name":"web2","Listen":"127.0.0.1:9002","Target":"127.0.0.1","TargetPort":80,"AllowedPeers":["AAAA"]}}"#,
        10,
    ))
    .unwrap();
    assert!(acl_bad.contains("Invalid AllowedPeers"), "{acl_bad}");
    let local_bad = String::from_utf8(control.handle(
        br#"{"id":14,"method":"ClientServices","params":{"Action":"add","Kind":"socks","Listen":"127.0.0.1:0","LocalDestination":"bad name"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        local_bad.contains("Invalid LocalDestination"),
        "{local_bad}"
    );
    let max_kind = String::from_utf8(control.handle(
        br#"{"id":9,"method":"ClientServices","params":{"Action":"add","Kind":"socks","Listen":"127.0.0.1:0","MaxConnections":8}}"#,
        10,
    ))
    .unwrap();
    assert!(
        max_kind.contains("MaxConnections requires tcp-client or tcp-server"),
        "{max_kind}"
    );
    let max_range = String::from_utf8(control.handle(
        br#"{"id":10,"method":"ClientServices","params":{"Action":"add","Kind":"tcp-client","Name":"web","Listen":"127.0.0.1:9001","Target":"site.i2p","TargetPort":80,"MaxConnections":65}}"#,
        10,
    ))
    .unwrap();
    assert!(
        max_range.contains("MaxConnections must be 0..64"),
        "{max_range}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn control_config_validate_and_apply_queue() {
    use ghosts_i2p::control::{ConfigProposal, ConfigView, Control};
    let mut control = Control::local();
    control.set_config_snapshot(ConfigView {
        bandwidth_kbps: 64,
        log_level: "warn".into(),
        share: 100,
        ntp_enabled: false,
        ntp_interval_hours: 72,
        ntp_servers: vec![],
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
        persist_profiles: true,
        persist_addressbook: true,
        persist_netdb_interval_seconds: 60,
        trust_enabled: false,
        trust_hidden: false,
        trust_routers: vec![],
        family: String::new(),
        trust_family: String::new(),
        notransit: false,
        max_transit_tunnels: 25000,
        ntp_from_peers: false,
        addressbook_enabled: false,
        httpproxy_enabled: false,
        socksproxy_enabled: false,
        http_enabled: false,
        sam_enabled: false,
        sam_address: "127.0.0.1".into(),
        sam_port: 7656,
        sam_udp_port: 0,
        bob_enabled: false,
        bob_address: "127.0.0.1".into(),
        bob_port: 2827,
        i2cp_enabled: false,
        i2cp_address: "127.0.0.1".into(),
        i2cp_port: 7654,
        i2pcontrol_enabled: false,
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
        i2pcontrol_address: "127.0.0.1".into(),
        i2pcontrol_port: 7650,
        i2pcontrol_cert: "i2pcontrol.crt.pem".into(),
        i2pcontrol_key: "i2pcontrol.key.pem".into(),
        certs_dir: String::new(),
        httpproxy_address: "127.0.0.1".into(),
        httpproxy_port: 4444,
        socksproxy_address: "127.0.0.1".into(),
        socksproxy_port: 4447,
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
    });
    let valid = String::from_utf8(control.handle(
        br#"{"id":1,"method":"ConfigValidate","params":{"BandwidthKbps":128,"LogLevel":"debug","Share":50,"NtpEnabled":false,"NtpIntervalHours":24,"NtpServers":[]}}"#,
        10,
    ))
    .unwrap();
    assert!(valid.contains(r#""Valid":true"#), "{valid}");
    assert!(valid.contains(r#""RestartRequired":false"#), "{valid}");
    assert!(valid.contains(r#""bandwidth""#), "{valid}");
    assert!(valid.contains(r#""log_level""#), "{valid}");
    assert!(valid.contains(r#""share""#), "{valid}");
    let invalid = String::from_utf8(control.handle(
        br#"{"id":2,"method":"ConfigValidate","params":{"BandwidthKbps":128,"LogLevel":"debug","Share":50,"NtpEnabled":true,"NtpIntervalHours":24,"NtpServers":["127.0.0.2:123"]}}"#,
        10,
    ))
    .unwrap();
    assert!(invalid.contains(r#""Valid":false"#), "{invalid}");
    assert!(
        invalid.contains("NTP requires at least three servers"),
        "{invalid}"
    );
    let apply = String::from_utf8(control.handle(
        br#"{"id":3,"method":"ConfigApply","params":{"BandwidthKbps":128,"LogLevel":"debug","Share":50,"NtpEnabled":false,"NtpIntervalHours":24,"NtpServers":[]}}"#,
        10,
    ))
    .unwrap();
    assert!(apply.contains(r#""Accepted":true"#), "{apply}");
    assert_eq!(
        control.take_config_proposal(),
        Some(ConfigProposal {
            bandwidth_kbps: 128,
            log_level: "debug".into(),
            share: 50,
            ntp_enabled: false,
            ntp_interval_hours: 24,
            ntp_servers: vec![],
            persist_profiles: true,
            persist_addressbook: true,
            persist_netdb_interval_seconds: 60,
            trust_enabled: false,
            trust_hidden: false,
            trust_routers: vec![],
            family: String::new(),
            trust_family: String::new(),
            notransit: false,
            max_transit_tunnels: 25000,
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
            addressbook_enabled: false,
            sam_enabled: false,
            sam_address: "127.0.0.1".into(),
            sam_port: 7656,
            sam_udp_port: 0,
            bob_enabled: false,
            bob_address: "127.0.0.1".into(),
            bob_port: 2827,
            i2cp_enabled: false,
            i2cp_address: "127.0.0.1".into(),
            i2cp_port: 7654,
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
            http_password: String::new(),
            i2pcontrol_password: String::new(),
        })
    );
    let _ = String::from_utf8(control.handle(
        br#"{"id":4,"method":"ConfigApply","params":{"BandwidthKbps":256,"LogLevel":"info","Share":25,"NtpEnabled":false,"NtpIntervalHours":24,"NtpServers":[]}}"#,
        10,
    ))
    .unwrap();
    let pending = String::from_utf8(control.handle(
        br#"{"id":5,"method":"ConfigApply","params":{"BandwidthKbps":256,"LogLevel":"info","Share":25,"NtpEnabled":false,"NtpIntervalHours":24,"NtpServers":[]}}"#,
        10,
    ))
    .unwrap();
    assert!(
        pending.contains("Another config apply is pending"),
        "{pending}"
    );
    assert!(control.take_config_proposal().is_some());
    control.set_apply_result_at(Ok("configuration applied and saved".into()), 11);
    let out =
        String::from_utf8(control.handle(br#"{"id":6,"method":"ConfigGet","params":{}}"#, 12))
            .unwrap();
    assert!(out.contains(r#""LastApplyOk":true"#), "{out}");
    assert!(
        out.contains(r#""LastApplyMessage":"configuration applied and saved""#),
        "{out}"
    );
    assert!(out.contains(r#""PersistProfiles":true"#), "{out}");
    assert!(out.contains(r#""PersistAddressbook":true"#), "{out}");
    assert!(out.contains(r#""PersistNetdbIntervalSeconds":60"#), "{out}");
    assert!(out.contains(r#""Notransit":false"#), "{out}");
    assert!(out.contains(r#""MaxTransitTunnels":25000"#), "{out}");
    let persist = String::from_utf8(control.handle(
        br#"{"id":7,"method":"ConfigValidate","params":{"BandwidthKbps":128,"LogLevel":"debug","Share":50,"NtpEnabled":false,"NtpIntervalHours":24,"NtpServers":[],"PersistProfiles":false,"PersistAddressbook":false,"PersistNetdbIntervalSeconds":30}}"#,
        13,
    ))
    .unwrap();
    assert!(persist.contains(r#""Valid":true"#), "{persist}");
    assert!(persist.contains(r#""RestartRequired":false"#), "{persist}");
    assert!(persist.contains(r#""persist_profiles""#), "{persist}");
    assert!(persist.contains(r#""persist_addressbook""#), "{persist}");
    assert!(persist.contains(r#""persist_netdb_interval""#), "{persist}");
    let bad = String::from_utf8(control.handle(
        br#"{"id":8,"method":"ConfigValidate","params":{"BandwidthKbps":128,"LogLevel":"debug","Share":50,"NtpEnabled":false,"NtpIntervalHours":24,"NtpServers":[],"PersistNetdbIntervalSeconds":14}}"#,
        13,
    ))
    .unwrap();
    assert!(bad.contains(r#""Valid":false"#), "{bad}");
    assert!(bad.contains("Invalid NetDb persist interval"), "{bad}");
    let transit = String::from_utf8(control.handle(
        br#"{"id":9,"method":"ConfigValidate","params":{"BandwidthKbps":128,"LogLevel":"debug","Share":50,"NtpEnabled":false,"NtpIntervalHours":24,"NtpServers":[],"Notransit":true,"MaxTransitTunnels":64}}"#,
        13,
    ))
    .unwrap();
    assert!(transit.contains(r#""Valid":true"#), "{transit}");
    assert!(transit.contains(r#""RestartRequired":false"#), "{transit}");
    assert!(transit.contains(r#""notransit""#), "{transit}");
    assert!(transit.contains(r#""limits_transittunnels""#), "{transit}");
    let transit_bad = String::from_utf8(control.handle(
        br#"{"id":10,"method":"ConfigValidate","params":{"BandwidthKbps":128,"LogLevel":"debug","Share":50,"NtpEnabled":false,"NtpIntervalHours":24,"NtpServers":[],"MaxTransitTunnels":1}}"#,
        13,
    ))
    .unwrap();
    assert!(transit_bad.contains(r#""Valid":false"#), "{transit_bad}");
    assert!(
        transit_bad.contains("Invalid transit tunnel limit"),
        "{transit_bad}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn control_config_restart_required_fields_preview_and_queue_save() {
    use ghosts_i2p::control::{ConfigView, Control};
    let mut control = Control::local();
    control.set_config_snapshot(ConfigView {
        bandwidth_kbps: 64,
        log_level: "warn".into(),
        share: 100,
        ntp_enabled: false,
        ntp_interval_hours: 72,
        ntp_servers: vec![],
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
        persist_profiles: true,
        persist_addressbook: true,
        persist_netdb_interval_seconds: 60,
        trust_enabled: false,
        trust_hidden: false,
        trust_routers: vec![],
        family: String::new(),
        trust_family: String::new(),
        notransit: false,
        max_transit_tunnels: 25000,
        ntp_from_peers: false,
        addressbook_enabled: false,
        httpproxy_enabled: false,
        socksproxy_enabled: false,
        http_enabled: false,
        sam_enabled: false,
        sam_address: "127.0.0.1".into(),
        sam_port: 7656,
        sam_udp_port: 0,
        bob_enabled: false,
        bob_address: "127.0.0.1".into(),
        bob_port: 2827,
        i2cp_enabled: false,
        i2cp_address: "127.0.0.1".into(),
        i2cp_port: 7654,
        i2pcontrol_enabled: false,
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
        i2pcontrol_address: "127.0.0.1".into(),
        i2pcontrol_port: 7650,
        i2pcontrol_cert: "i2pcontrol.crt.pem".into(),
        i2pcontrol_key: "i2pcontrol.key.pem".into(),
        certs_dir: String::new(),
        httpproxy_address: "127.0.0.1".into(),
        httpproxy_port: 4444,
        socksproxy_address: "127.0.0.1".into(),
        socksproxy_port: 4447,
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
    });
    let validate = String::from_utf8(control.handle(
        br#"{"id":1,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"Port":7654,"Ipv4":true,"Ipv6":true}}"#,
        10,
    ))
    .unwrap();
    assert!(validate.contains(r#""Valid":true"#), "{validate}");
    assert!(validate.contains(r#""RestartRequired":true"#), "{validate}");
    assert!(validate.contains(r#""port""#), "{validate}");
    assert!(validate.contains(r#""ipv6""#), "{validate}");
    assert!(validate.contains("restart required"), "{validate}");
    assert!(!validate.contains(r#""http_password""#), "{validate}");
    assert!(!validate.contains(r#""i2pcontrol_password""#), "{validate}");
    let trust = String::from_utf8(control.handle(
        br#"{"id":4,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"TrustEnabled":true,"TrustHidden":true,"TrustRouters":["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="],"Port":4567,"Ipv4":true,"Ipv6":false}}"#,
        10,
    ))
    .unwrap();
    assert!(trust.contains(r#""Valid":true"#), "{trust}");
    assert!(trust.contains(r#""RestartRequired":true"#), "{trust}");
    assert!(trust.contains(r#""trust_enabled""#), "{trust}");
    assert!(trust.contains(r#""trust_hidden""#), "{trust}");
    let hidden = String::from_utf8(control.handle(
        br#"{"id":11,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"TrustHidden":true}}"#,
        10,
    )).unwrap();
    assert!(hidden.contains("Hidden mode requires trust"), "{hidden}");
    assert!(trust.contains(r#""trust_routers""#), "{trust}");
    let trust_bad = String::from_utf8(control.handle(
        br#"{"id":5,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"TrustEnabled":true,"TrustRouters":[]}}"#,
        10,
    ))
    .unwrap();
    assert!(trust_bad.contains(r#""Valid":false"#), "{trust_bad}");
    assert!(
        trust_bad.contains("Trust requires at least one trusted router"),
        "{trust_bad}"
    );
    let trust_zero = String::from_utf8(control.handle(
        br#"{"id":6,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"TrustEnabled":false,"TrustRouters":["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]}}"#,
        10,
    ))
    .unwrap();
    assert!(trust_zero.contains(r#""Valid":false"#), "{trust_zero}");
    let invalid = String::from_utf8(control.handle(
        br#"{"id":2,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"Ipv4":false,"Ipv6":false}}"#,
        10,
    ))
    .unwrap();
    assert!(invalid.contains(r#""Valid":false"#), "{invalid}");
    assert!(invalid.contains("At least one address family"), "{invalid}");
    let family = String::from_utf8(control.handle(
        br#"{"id":12,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"Family":"MyFamily","TrustFamily":"FamilyA, family-b","TrustEnabled":true,"TrustRouters":[]}}"#,
        10,
    ))
    .unwrap();
    assert!(family.contains(r#""Valid":true"#), "{family}");
    assert!(family.contains(r#""RestartRequired":true"#), "{family}");
    assert!(family.contains(r#""family""#), "{family}");
    assert!(family.contains(r#""trust_family""#), "{family}");
    let family_only = String::from_utf8(control.handle(
        br#"{"id":15,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"Family":"myfamily"}}"#,
        10,
    ))
    .unwrap();
    assert!(family_only.contains(r#""Valid":true"#), "{family_only}");
    assert!(
        family_only.contains(r#""RestartRequired":true"#),
        "{family_only}"
    );
    assert!(family_only.contains(r#""family""#), "{family_only}");
    let family_bad = String::from_utf8(control.handle(
        br#"{"id":13,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"Family":"bad name"}}"#,
        10,
    ))
    .unwrap();
    assert!(family_bad.contains(r#""Valid":false"#), "{family_bad}");
    assert!(family_bad.contains("Invalid family name"), "{family_bad}");
    let trust_family_bad = String::from_utf8(control.handle(
        br#"{"id":14,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"TrustFamily":"a,a"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        trust_family_bad.contains(r#""Valid":false"#),
        "{trust_family_bad}"
    );
    assert!(
        trust_family_bad.contains("Invalid trusted family list"),
        "{trust_family_bad}"
    );
    let policy = String::from_utf8(control.handle(
        br#"{"id":16,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"ExploratoryOutboundLength":4,"ExploratoryOutboundQuantity":6,"HttpProxyInboundLength":2,"HttpProxyOutboundQuantity":7,"HttpProxyProfile":2,"HttpProxyMaxWindow":256,"HttpProxyCloseIdleMs":1000,"HttpProxyNewDestOnResume":true,"SocksProxyInboundQuantity":4,"SocksProxyProfile":2,"SocksProxyMaxWindow":128,"SocksProxyCloseIdleMs":2000,"SocksProxyNewDestOnResume":true,"SharedDestInboundLength":2,"SharedDestOutboundQuantity":5,"SharedDestProfile":1}}"#,
        10,
    ))
    .unwrap();
    assert!(policy.contains(r#""Valid":true"#), "{policy}");
    assert!(policy.contains(r#""RestartRequired":true"#), "{policy}");
    for expected in [
        r#""exploratory_outbound_length""#,
        r#""httpproxy_inbound_length""#,
        r#""httpproxy_profile""#,
        r#""httpproxy_max_window""#,
        r#""httpproxy_close_idle_ms""#,
        r#""httpproxy_new_dest_on_resume""#,
        r#""socksproxy_inbound_quantity""#,
        r#""socksproxy_profile""#,
        r#""socksproxy_max_window""#,
        r#""socksproxy_close_idle_ms""#,
        r#""socksproxy_new_dest_on_resume""#,
        r#""shareddest_inbound_length""#,
        r#""shareddest_outbound_quantity""#,
        r#""shareddest_profile""#,
    ] {
        assert!(policy.contains(expected), "missing {expected} in {policy}");
    }
    let policy_bad_profile = String::from_utf8(control.handle(
        br#"{"id":17,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"HttpProxyProfile":3}}"#,
        10,
    ))
    .unwrap();
    assert!(
        policy_bad_profile.contains(r#""Valid":false"#),
        "{policy_bad_profile}"
    );
    assert!(
        policy_bad_profile.contains("Invalid httpproxy_profile"),
        "{policy_bad_profile}"
    );
    let policy_bad_resume = String::from_utf8(control.handle(
        br#"{"id":18,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"HttpProxyNewDestOnResume":true}}"#,
        10,
    ))
    .unwrap();
    assert!(
        policy_bad_resume.contains(r#""Valid":false"#),
        "{policy_bad_resume}"
    );
    assert!(
        policy_bad_resume.contains("newDestOnResume requires nonzero closeIdleTime"),
        "{policy_bad_resume}"
    );
    let control_validate = String::from_utf8(control.handle(
        br#"{"id":19,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"I2pControlEnabled":true,"I2pControlAddress":"127.0.0.9","I2pControlPort":7659,"I2pControlCert":"control.crt.pem","I2pControlKey":"control.key.pem","CertsDir":"/tmp/ghosts-i2p-certs"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        control_validate.contains(r#""Valid":true"#),
        "{control_validate}"
    );
    assert!(
        control_validate.contains(r#""RestartRequired":true"#),
        "{control_validate}"
    );
    for expected in [
        r#""i2pcontrol_enabled""#,
        r#""i2pcontrol_address""#,
        r#""i2pcontrol_port""#,
        r#""i2pcontrol_cert""#,
        r#""i2pcontrol_key""#,
        r#""certs_dir""#,
    ] {
        assert!(
            control_validate.contains(expected),
            "missing {expected} in {control_validate}"
        );
    }
    let control_bad_address = String::from_utf8(control.handle(
        br#"{"id":20,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"I2pControlAddress":"not-an-ip"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        control_bad_address.contains(r#""Valid":false"#),
        "{control_bad_address}"
    );
    assert!(
        control_bad_address.contains("Invalid I2pControlAddress"),
        "{control_bad_address}"
    );
    let control_bad_cert = String::from_utf8(control.handle(
        br#"{"id":21,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"I2pControlCert":""}}"#,
        10,
    ))
    .unwrap();
    assert!(
        control_bad_cert.contains(r#""Valid":false"#),
        "{control_bad_cert}"
    );
    assert!(
        control_bad_cert.contains("Invalid I2pControlCert"),
        "{control_bad_cert}"
    );
    let web_console = String::from_utf8(control.handle(
        br#"{"id":22,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"HttpProxyEnabled":true,"HttpProxyAddress":"127.0.0.5","HttpProxyPort":4445,"SocksProxyEnabled":true,"SocksProxyAddress":"127.0.0.6","SocksProxyPort":4448,"HttpEnabled":true,"HttpAddress":"127.0.0.7","HttpPort":7071,"HttpAuth":true,"HttpPassword":"console-secret","I2pControlPassword":"control-secret","HttpUser":"console-user","HttpStrictHeaders":false,"HttpHostname":"console.local","HttpWebroot":"/console","HttpLang":"german","HttpShowTotalTcsr":true,"HttpTheme":"dark"}}"#,
        10,
    ))
    .unwrap();
    assert!(web_console.contains(r#""Valid":true"#), "{web_console}");
    assert!(
        web_console.contains(r#""RestartRequired":true"#),
        "{web_console}"
    );
    for expected in [
        r#""httpproxy_enabled""#,
        r#""httpproxy_address""#,
        r#""httpproxy_port""#,
        r#""socksproxy_enabled""#,
        r#""socksproxy_address""#,
        r#""socksproxy_port""#,
        r#""http_enabled""#,
        r#""http_address""#,
        r#""http_port""#,
        r#""http_user""#,
        r#""http_strict_headers""#,
        r#""http_hostname""#,
        r#""http_webroot""#,
        r#""http_lang""#,
        r#""http_show_total_tcsr""#,
        r#""http_theme""#,
        r#""http_password""#,
        r#""i2pcontrol_password""#,
    ] {
        assert!(
            web_console.contains(expected),
            "missing {expected} in {web_console}"
        );
    }
    let web_auth_no_pass = String::from_utf8(control.handle(
        br#"{"id":23,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"HttpAuth":true}}"#,
        10,
    ))
    .unwrap();
    assert!(
        web_auth_no_pass.contains(r#""Valid":false"#),
        "{web_auth_no_pass}"
    );
    assert!(
        web_auth_no_pass.contains("requires configured password"),
        "{web_auth_no_pass}"
    );
    let bad_http_password = String::from_utf8(control.handle(
        br#"{"id":24,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"HttpPassword":"bad\npass"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        bad_http_password.contains("Invalid HttpPassword"),
        "{bad_http_password}"
    );
    let bad_control_password = String::from_utf8(control.handle(
        br#"{"id":25,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"I2pControlPassword":" leading"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        bad_control_password.contains("Invalid I2pControlPassword"),
        "{bad_control_password}"
    );
    let apply = String::from_utf8(control.handle(
        br#"{"id":3,"method":"ConfigApply","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"Port":7654,"I2pControlEnabled":true,"I2pControlAddress":"127.0.0.9","I2pControlPort":7659,"I2pControlCert":"control.crt.pem","I2pControlKey":"control.key.pem","I2pControlPassword":"control-secret","CertsDir":"/tmp/ghosts-i2p-certs","HttpProxyEnabled":true,"HttpProxyAddress":"127.0.0.5","HttpProxyPort":4445,"HttpEnabled":true,"HttpAddress":"127.0.0.7","HttpPort":7071,"HttpAuth":true,"HttpPassword":"console-secret","HttpUser":"console-user","HttpStrictHeaders":false,"HttpHostname":"console.local","HttpWebroot":"/console","HttpLang":"german","HttpShowTotalTcsr":true,"HttpTheme":"dark"}}"#,
        10,
    ))
    .unwrap();
    assert!(apply.contains(r#""Accepted":true"#), "{apply}");
    let proposal = control
        .take_config_proposal()
        .expect("restart save proposal");
    assert_eq!(proposal.port, 7654);
    assert!(proposal.ipv4);
    assert!(!proposal.ipv6);
    assert!(proposal.i2pcontrol_enabled);
    assert_eq!(proposal.i2pcontrol_address, "127.0.0.9");
    assert_eq!(proposal.i2pcontrol_port, 7659);
    assert_eq!(proposal.i2pcontrol_cert, "control.crt.pem");
    assert_eq!(proposal.i2pcontrol_key, "control.key.pem");
    assert_eq!(proposal.certs_dir, "/tmp/ghosts-i2p-certs");
    assert!(proposal.httpproxy_enabled);
    assert_eq!(proposal.httpproxy_address, "127.0.0.5");
    assert_eq!(proposal.httpproxy_port, 4445);
    assert!(proposal.http_enabled);
    assert_eq!(proposal.http_address, "127.0.0.7");
    assert_eq!(proposal.http_port, 7071);
    assert_eq!(proposal.http_user, "console-user");
    assert!(!proposal.http_strict_headers);
    assert_eq!(proposal.http_hostname, "console.local");
    assert_eq!(proposal.http_webroot, "/console");
    assert_eq!(proposal.http_lang, "german");
    assert!(proposal.http_show_total_tcsr);
    assert_eq!(proposal.http_theme, "dark");
    assert!(proposal.http_auth);
    assert_eq!(proposal.http_password, "console-secret");
    assert_eq!(proposal.i2pcontrol_password, "control-secret");
    let debug = format!("{proposal:?}");
    assert!(debug.contains("<redacted>"), "{debug}");
    assert!(!debug.contains("console-secret"), "{debug}");
    assert!(!debug.contains("control-secret"), "{debug}");
}

#[cfg(target_os = "linux")]
#[cfg(target_os = "linux")]
#[test]
fn control_config_validate_network_transport_and_listener_fields() {
    use ghosts_i2p::control::{ConfigView, Control};
    let mut control = Control::local();
    control.set_config_snapshot(ConfigView {
        bandwidth_kbps: 64,
        log_level: "warn".into(),
        ntp_servers: vec![],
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
        sam_enabled: false,
        sam_address: "127.0.0.1".into(),
        sam_port: 7656,
        sam_udp_port: 0,
        bob_enabled: false,
        bob_address: "127.0.0.1".into(),
        bob_port: 2827,
        i2cp_enabled: false,
        i2cp_address: "127.0.0.1".into(),
        i2cp_port: 7654,
        i2pcontrol_address: "127.0.0.1".into(),
        i2pcontrol_cert: "i2pcontrol.crt.pem".into(),
        i2pcontrol_key: "i2pcontrol.key.pem".into(),
        httpproxy_address: "127.0.0.1".into(),
        socksproxy_address: "127.0.0.1".into(),
        http_address: "127.0.0.1".into(),
        http_user: "i2pd".into(),
        http_hostname: "localhost".into(),
        http_webroot: "/".into(),
        http_lang: "english".into(),
        http_theme: "light".into(),
        ..Default::default()
    });
    let validate = String::from_utf8(control.handle(
        br#"{"id":1,"method":"ConfigValidate","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"Nat":false,"UpnpEnabled":false,"UpnpName":"Ghosts-I2P Router","Host":"8.8.8.8","Ntcp2Enabled":true,"Ntcp2Published":true,"Ntcp2Port":14567,"Ssu2Enabled":false,"Ssu2Published":false,"Ssu2Port":14568,"AddressbookEnabled":false,"SamEnabled":true,"SamAddress":"127.0.0.2","SamPort":7657,"SamPortUdp":7658,"BobEnabled":true,"BobAddress":"127.0.0.3","BobPort":2828,"I2cpEnabled":true,"I2cpAddress":"127.0.0.4","I2cpPort":7655}}"#,
        10,
    ))
    .unwrap();
    assert!(validate.contains(r#""Valid":true"#), "{validate}");
    assert!(validate.contains(r#""RestartRequired":true"#), "{validate}");
    for field in [
        "nat",
        "upnp_enabled",
        "upnp_name",
        "host",
        "ntcp2_port",
        "ssu2_enabled",
        "ssu2_published",
        "ssu2_port",
        "addressbook_enabled",
        "sam_enabled",
        "sam_address",
        "sam_port",
        "sam_portudp",
        "bob_enabled",
        "bob_address",
        "bob_port",
        "i2cp_enabled",
        "i2cp_address",
        "i2cp_port",
    ] {
        assert!(
            validate.contains(&format!(r#""{field}""#)),
            "{field}: {validate}"
        );
    }
    for (id, payload, expected) in [
        (
            2,
            r#"{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"Host":"not-an-ip"}"#,
            "Invalid Host",
        ),
        (
            3,
            r#"{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"UpnpName":""}"#,
            "Invalid UpnpName",
        ),
        (
            4,
            r#"{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"SamAddress":"bad"}"#,
            "Invalid SamAddress",
        ),
    ] {
        let request = format!(r#"{{"id":{id},"method":"ConfigValidate","params":{payload}}}"#);
        let response = String::from_utf8(control.handle(request.as_bytes(), 10)).unwrap();
        assert!(response.contains(r#""Valid":false"#), "{response}");
        assert!(response.contains(expected), "{response}");
    }
    let apply = String::from_utf8(control.handle(
        br#"{"id":5,"method":"ConfigApply","params":{"BandwidthKbps":64,"LogLevel":"warn","Share":100,"NtpEnabled":false,"NtpIntervalHours":72,"NtpServers":[],"Nat":false,"UpnpEnabled":false,"UpnpName":"Ghosts-I2P Router","Host":"8.8.8.8","Ntcp2Enabled":true,"Ntcp2Published":true,"Ntcp2Port":14567,"Ssu2Enabled":false,"Ssu2Published":false,"Ssu2Port":14568,"AddressbookEnabled":false,"SamEnabled":true,"SamAddress":"127.0.0.2","SamPort":7657,"SamPortUdp":7658,"BobEnabled":true,"BobAddress":"127.0.0.3","BobPort":2828,"I2cpEnabled":true,"I2cpAddress":"127.0.0.4","I2cpPort":7655}}"#,
        10,
    ))
    .unwrap();
    assert!(apply.contains(r#""Accepted":true"#), "{apply}");
    let proposal = control.take_config_proposal().unwrap();
    assert!(!proposal.nat);
    assert!(!proposal.upnp_enabled);
    assert_eq!(proposal.upnp_name, "Ghosts-I2P Router");
    assert_eq!(proposal.host, "8.8.8.8");
    assert_eq!(proposal.ntcp2_port, 14567);
    assert!(!proposal.ssu2_enabled && !proposal.ssu2_published);
    assert_eq!(proposal.ssu2_port, 14568);
    assert!(!proposal.addressbook_enabled);
    assert!(proposal.sam_enabled && proposal.bob_enabled && proposal.i2cp_enabled);
    assert_eq!(proposal.sam_address, "127.0.0.2");
    assert_eq!(proposal.sam_port, 7657);
    assert_eq!(proposal.sam_udp_port, 7658);
    assert_eq!(proposal.bob_address, "127.0.0.3");
    assert_eq!(proposal.bob_port, 2828);
    assert_eq!(proposal.i2cp_address, "127.0.0.4");
    assert_eq!(proposal.i2cp_port, 7655);
}

#[test]
fn control_destination_actions_validate_and_queue() {
    use ghosts_i2p::control::{Control, DestinationAction};
    let mut control = Control::local();
    let list =
        String::from_utf8(control.handle(br#"{"id":1,"method":"Destinations","params":{}}"#, 10))
            .unwrap();
    assert!(list.contains(r#""Destinations":[]"#), "{list}");
    let create = String::from_utf8(control.handle(
        br#"{"id":2,"method":"Destinations","params":{"Action":"create"}}"#,
        10,
    ))
    .unwrap();
    assert!(create.contains(r#""Accepted":true"#), "{create}");
    assert_eq!(
        control.take_destination_actions(),
        vec![DestinationAction::Create]
    );
    let bad = String::from_utf8(control.handle(
        br#"{"id":3,"method":"Destinations","params":{"Action":"publish","Destination":""}}"#,
        10,
    ))
    .unwrap();
    assert!(bad.contains("Invalid destination"), "{bad}");
    let publish = String::from_utf8(control.handle(
        br#"{"id":4,"method":"Destinations","params":{"Action":"publish","Destination":"site.i2p"}}"#,
        10,
    ))
    .unwrap();
    assert!(publish.contains(r#""Accepted":true"#), "{publish}");
    let remove = String::from_utf8(control.handle(
        br#"{"id":5,"method":"Destinations","params":{"Action":"remove","Destination":"site.i2p"}}"#,
        10,
    ))
    .unwrap();
    assert!(remove.contains(r#""Accepted":true"#), "{remove}");
    assert_eq!(
        control.take_destination_actions(),
        vec![
            DestinationAction::Publish {
                destination: "site.i2p".into()
            },
            DestinationAction::Remove {
                destination: "site.i2p".into()
            }
        ]
    );
    let withdraw = String::from_utf8(control.handle(
        br#"{"id":6,"method":"Destinations","params":{"Action":"withdraw","Destination":"site.i2p"}}"#,
        10,
    ))
    .unwrap();
    assert!(withdraw.contains(r#""Accepted":true"#), "{withdraw}");
    let import = String::from_utf8(control.handle(
        br#"{"id":7,"method":"Destinations","params":{"Action":"import","Path":"/tmp/site-key.dat"}}"#,
        10,
    ))
    .unwrap();
    assert!(import.contains(r#""Accepted":true"#), "{import}");
    assert_eq!(
        control.take_destination_actions(),
        vec![
            DestinationAction::Withdraw {
                destination: "site.i2p".into()
            },
            DestinationAction::Import {
                path: "/tmp/site-key.dat".into()
            }
        ]
    );
    let bad_import = String::from_utf8(control.handle(
        br#"{"id":8,"method":"Destinations","params":{"Action":"import","Path":""}}"#,
        10,
    ))
    .unwrap();
    assert!(bad_import.contains("Invalid Path"), "{bad_import}");
    let bad_action = String::from_utf8(control.handle(
        br#"{"id":9,"method":"Destinations","params":{"Action":"export"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        bad_action.contains("Unsupported destination action"),
        "{bad_action}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn control_client_services_lifecycle_actions_validate_and_queue() {
    use ghosts_i2p::control::{Control, ServiceAction};
    let mut control = Control::local();
    let stop = String::from_utf8(control.handle(
        br#"{"id":1,"method":"ClientServices","params":{"Action":"stop","Kind":"socks","Name":"SOCKS"}}"#,
        10,
    ))
    .unwrap();
    assert!(stop.contains(r#""Accepted":true"#), "{stop}");
    let start = String::from_utf8(control.handle(
        br#"{"id":2,"method":"ClientServices","params":{"Action":"start","Kind":"socks","Name":"SOCKS"}}"#,
        10,
    ))
    .unwrap();
    assert!(start.contains(r#""Accepted":true"#), "{start}");
    let update_missing_name = String::from_utf8(control.handle(
        br#"{"id":3,"method":"ClientServices","params":{"Action":"update","Kind":"tcp-server","Listen":"127.0.0.1:9001","Target":"127.0.0.1","TargetPort":9002}}"#,
        10,
    ))
    .unwrap();
    assert!(
        update_missing_name.contains("Name is required"),
        "{update_missing_name}"
    );
    let update = String::from_utf8(control.handle(
        br#"{"id":4,"method":"ClientServices","params":{"Action":"update","Kind":"tcp-server","Name":"web","Listen":"127.0.0.1:9001","Target":"127.0.0.1","TargetPort":9002,"MaxConnections":12,"LocalDestination":"site.i2p"}}"#,
        10,
    ))
    .unwrap();
    assert!(update.contains(r#""Accepted":true"#), "{update}");
    assert_eq!(
        control.take_service_actions(),
        vec![
            ServiceAction::Stop {
                kind: "socks".into(),
                name: "SOCKS".into(),
            },
            ServiceAction::Start {
                kind: "socks".into(),
                name: "SOCKS".into(),
            },
            ServiceAction::Update {
                kind: "tcp-server".into(),
                name: "web".into(),
                listen: "127.0.0.1:9001".into(),
                target: "127.0.0.1".into(),
                target_port: 9002,
                max_connections: 12,
                allowed_peers: None,
                local_destination: Some("site.i2p".into()),
            }
        ]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn control_tunnel_entries_and_rebuild_action() {
    use ghosts_i2p::control::{Control, TunnelAction, TunnelDetail, TunnelStatus};
    let mut control = Control::local();
    control.set_tunnel_status(TunnelStatus {
        outbound: 1,
        outbound_pending: 1,
        inbound: 2,
        inbound_pending: 0,
    });
    control.set_tunnel_details(vec![TunnelDetail {
        direction: "outbound".into(),
        state: "active".into(),
        first_hop: "aabb".into(),
        hops: 2,
        age_seconds: 4,
        tunnel_id: 0,
    }]);
    let list = String::from_utf8(control.handle(br#"{"id":1,"method":"Tunnels","params":{}}"#, 10))
        .unwrap();
    assert!(
        list.contains(r#""Tunnels":[{"direction":"outbound","state":"active","firstHop":"aabb","hops":2,"ageSeconds":4,"tunnelId":0}]"#),
        "{list}"
    );
    let rebuild = String::from_utf8(control.handle(
        br#"{"id":2,"method":"Tunnels","params":{"Action":"rebuild"}}"#,
        10,
    ))
    .unwrap();
    assert!(rebuild.contains(r#""Accepted":true"#), "{rebuild}");
    assert_eq!(control.take_tunnel_actions(), vec![TunnelAction::Rebuild]);
    let bad = String::from_utf8(control.handle(
        br#"{"id":3,"method":"Tunnels","params":{"Action":"rotate"}}"#,
        10,
    ))
    .unwrap();
    assert!(bad.contains("Unsupported tunnel action"), "{bad}");
    let snapshot =
        String::from_utf8(control.handle(br#"{"id":4,"method":"StateSnapshot","params":{}}"#, 10))
            .unwrap();
    assert!(
        snapshot.contains(r#""TunnelEntries":[{"direction":"outbound""#),
        "{snapshot}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn control_peer_actions_validate_and_queue() {
    use ghosts_i2p::control::{Control, PeerAction};
    let mut control = Control::local();
    let router = "ab".repeat(32);
    let list = String::from_utf8(control.handle(
        br#"{"id":1,"method":"Peers","params":{"Action":"list"}}"#,
        10,
    ))
    .unwrap();
    assert!(list.contains(r#""Peers":[]"#), "{list}");
    let bad = String::from_utf8(control.handle(
        br#"{"id":2,"method":"Peers","params":{"Action":"disconnect","Router":"short"}}"#,
        10,
    ))
    .unwrap();
    assert!(bad.contains("Invalid Router"), "{bad}");
    let bad_action = String::from_utf8(control.handle(
        br#"{"id":3,"method":"Peers","params":{"Action":"export"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        bad_action.contains("Unsupported peer action"),
        "{bad_action}"
    );
    for (index, action) in ["disconnect", "connect", "reconnect"]
        .into_iter()
        .enumerate()
    {
        let request = format!(
            r#"{{"id":{},"method":"Peers","params":{{"Action":"{action}","Router":"{router}"}}}}"#,
            index + 4
        );
        let out = String::from_utf8(control.handle(request.as_bytes(), 10)).unwrap();
        assert!(out.contains(r#""Accepted":true"#), "{out}");
    }
    assert_eq!(
        control.take_peer_actions(),
        vec![
            PeerAction::Disconnect {
                router: router.clone()
            },
            PeerAction::Connect {
                router: router.clone()
            },
            PeerAction::Reconnect { router },
        ]
    );
    assert!(control.take_peer_actions().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn control_lookup_actions_validate_and_queue() {
    use ghosts_i2p::control::{Control, LookupAction};
    let mut control = Control::local();
    let key = "cd".repeat(32);
    let bad_kind = String::from_utf8(control.handle(
        br#"{"id":1,"method":"Lookup","params":{"Kind":"bogus","Key":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#,
        10,
    ))
    .unwrap();
    assert!(bad_kind.contains("Unsupported lookup kind"), "{bad_kind}");
    let bad_key = String::from_utf8(control.handle(
        br#"{"id":2,"method":"Lookup","params":{"Kind":"router","Key":"short"}}"#,
        10,
    ))
    .unwrap();
    assert!(bad_key.contains("Invalid Key"), "{bad_key}");
    let router = String::from_utf8(
        control.handle(
            format!(r#"{{"id":3,"method":"Lookup","params":{{"Kind":"router","Key":"{key}"}}}}"#)
                .as_bytes(),
            10,
        ),
    )
    .unwrap();
    assert!(router.contains(r#""Accepted":true"#), "{router}");
    let leaseset = String::from_utf8(
        control.handle(
            format!(r#"{{"id":4,"method":"Lookup","params":{{"Kind":"leaseset","Key":"{key}"}}}}"#)
                .as_bytes(),
            10,
        ),
    )
    .unwrap();
    assert!(leaseset.contains(r#""Accepted":true"#), "{leaseset}");
    assert_eq!(
        control.take_lookup_actions(),
        vec![
            LookupAction::Router { key: key.clone() },
            LookupAction::LeaseSet { key },
        ]
    );
    assert!(control.take_lookup_actions().is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn control_reseed_actions_validate_and_queue() {
    use ghosts_i2p::control::{Control, ReseedAction};
    let mut control = Control::local();
    let relative = String::from_utf8(control.handle(
        br#"{"id":1,"method":"Reseed","params":{"Path":"relative.su3"}}"#,
        10,
    ))
    .unwrap();
    assert!(relative.contains("Invalid Path"), "{relative}");
    let accepted = String::from_utf8(control.handle(
        br#"{"id":2,"method":"Reseed","params":{"Path":"/tmp/operator.su3"}}"#,
        10,
    ))
    .unwrap();
    assert!(accepted.contains(r#""Accepted":true"#), "{accepted}");
    assert_eq!(
        control.take_reseed_actions(),
        vec![ReseedAction::Import {
            path: "/tmp/operator.su3".into()
        }]
    );
    for _ in 0..4 {
        let _ = String::from_utf8(control.handle(
            br#"{"id":3,"method":"Reseed","params":{"Path":"/tmp/operator.su3"}}"#,
            10,
        ))
        .unwrap();
    }
    let full = String::from_utf8(control.handle(
        br#"{"id":4,"method":"Reseed","params":{"Path":"/tmp/operator.su3"}}"#,
        10,
    ))
    .unwrap();
    assert!(full.contains("Reseed action queue is full"), "{full}");
    assert_eq!(control.take_reseed_actions().len(), 4);
}

#[cfg(target_os = "linux")]
#[test]
fn control_logfile_writes_private_plain_and_clf_lines() {
    use ghosts_i2p::control::Control;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    let base = std::env::temp_dir().join(format!(
        "ghosts-i2p-log-control-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&base).unwrap();
    let plain = base.join("plain.log");
    let clf = base.join("clf.log");
    let mut control = Control::local();
    control.set_log_file(&plain, false).unwrap();
    control.push_log(3661, "info", "router", "hello\nworld");
    let text = fs::read_to_string(&plain).unwrap();
    assert_eq!(text, "01:01:01 info router hello world\n");
    let mode = fs::metadata(&plain).unwrap().permissions();
    assert_eq!(mode.mode() & 0o777, 0o600);
    let mut control = Control::local();
    control.set_log_file(&clf, true).unwrap();
    control.push_log(3661, "warn", "peers", "line");
    let text = fs::read_to_string(&clf).unwrap();
    assert_eq!(text, "[01/Jan/1970:01:01:01 +0000] warn peers line\n");
    assert!(control.set_log_file(&base, false).is_err());
    let _ = fs::remove_dir_all(&base);
}

#[cfg(target_os = "linux")]
#[test]
fn control_destination_and_service_info_details() {
    use ghosts_i2p::control::{
        Control, LeaseSetStatus, LocalDestinationStatus, RuntimeStats, ServiceStatus, StreamStatus,
    };
    let mut control = Control::local();
    control.set_runtime_stats(RuntimeStats {
        socks: true,
        http_proxy: true,
        sam: true,
        i2cp: true,
        tcp_client_forwards: 1,
        tcp_server_forwards: 1,
        ..RuntimeStats::default()
    });
    control.set_local_destinations(vec![LocalDestinationStatus {
        address: "abcd.b32.i2p".into(),
        aliases: vec!["abcd.b32.i2p".into(), "site.i2p".into()],
        transient: false,
        leasesets: vec![LeaseSetStatus {
            address: "abcd.b32.i2p".into(),
            store_type: 3,
            enc_type: 4,
        }],
        streams: vec![StreamStatus {
            id: 1,
            destination: "remote.b32.i2p".into(),
            sent: 2,
            received: 3,
        }],
    }]);
    control.set_service_statuses(vec![
        ServiceStatus {
            name: "SOCKS".into(),
            kind: "socks".into(),
            enabled: true,
            listen: "127.0.0.1:4447".into(),
            local_destination: "site.i2p".into(),
            target: String::new(),
            acl: "local".into(),
            max_connections: 32,
            allowed_peers: Vec::new(),
        },
        ServiceStatus {
            name: "SAM UDP".into(),
            kind: "sam-udp".into(),
            enabled: true,
            listen: "127.0.0.1:7658".into(),
            local_destination: "site.i2p".into(),
            target: String::new(),
            acl: "local".into(),
            max_connections: 0,
            allowed_peers: Vec::new(),
        },
    ]);
    let call = |control: &mut Control, request: &str| {
        String::from_utf8(control.handle(request.as_bytes(), 10)).unwrap()
    };
    let info = call(
        &mut control,
        r#"{"id":1,"method":"ClientServicesInfo","params":{}}"#,
    );
    assert!(info.contains(r#""SOCKS":{"enabled":true}"#), "{info}");
    assert!(
        info.contains(r#""I2PTunnel":{"client":1,"server":1}"#),
        "{info}"
    );
    assert!(info.contains(r#""SAMUDP":{"enabled":true}"#), "{info}");
    assert!(info.contains(r#""ServiceCount":2"#), "{info}");
    assert!(
        info.contains(r#"{"name":"SOCKS","kind":"socks","enabled":true,"listen":"127.0.0.1:4447""#),
        "{info}"
    );
    let dest_info = call(
        &mut control,
        r#"{"id":2,"method":"LocalDestinationInfo","params":{"destination":"site.i2p"}}"#,
    );
    assert!(
        dest_info.contains(r#""destination":"abcd.b32.i2p""#),
        "{dest_info}"
    );
    assert!(
        dest_info.contains(r#""aliases":["abcd.b32.i2p","site.i2p"]"#),
        "{dest_info}"
    );
    assert!(dest_info.contains(r#""transient":false"#), "{dest_info}");
    assert!(dest_info.contains(r#""leaseSetCount":1"#), "{dest_info}");
    assert!(dest_info.contains(r#""streamCount":1"#), "{dest_info}");
    let list = call(
        &mut control,
        r#"{"id":3,"method":"Destinations","params":{"Action":"list"}}"#,
    );
    assert!(list.contains(r#""Count":1"#), "{list}");
    let detail = call(
        &mut control,
        r#"{"id":4,"method":"Destinations","params":{"Action":"info","Destination":"site.i2p"}}"#,
    );
    assert!(
        detail.contains(r#""Destination":{"address":"abcd.b32.i2p""#),
        "{detail}"
    );
    assert!(detail.contains(r#""Revision":"#), "{detail}");
    let missing = call(
        &mut control,
        r#"{"id":5,"method":"Destinations","params":{"Action":"info","Destination":"missing.i2p"}}"#,
    );
    assert!(missing.contains("Destination not found"), "{missing}");
    let bad = call(
        &mut control,
        r#"{"id":6,"method":"Destinations","params":{"Action":"info","Destination":""}}"#,
    );
    assert!(bad.contains("Invalid destination"), "{bad}");
    let services = call(
        &mut control,
        r#"{"id":7,"method":"ClientServices","params":{"Action":"list"}}"#,
    );
    assert!(services.contains(r#""Count":2"#), "{services}");
    let service = call(
        &mut control,
        r#"{"id":8,"method":"ClientServices","params":{"Action":"info","Kind":"socks","Name":"SOCKS"}}"#,
    );
    assert!(
        service.contains(r#""Service":{"name":"SOCKS","kind":"socks","enabled":true"#),
        "{service}"
    );
    assert!(service.contains(r#""maxConnections":32"#), "{service}");
    let missing_service = call(
        &mut control,
        r#"{"id":9,"method":"ClientServices","params":{"Action":"info","Kind":"socks","Name":"missing"}}"#,
    );
    assert!(
        missing_service.contains("Service not found"),
        "{missing_service}"
    );
    let bad_kind = call(
        &mut control,
        r#"{"id":10,"method":"ClientServices","params":{"Action":"info","Kind":"telnet"}}"#,
    );
    assert!(bad_kind.contains("Unsupported service kind"), "{bad_kind}");
}

#[cfg(target_os = "linux")]
#[test]
fn control_torrents_list_status_and_actions() {
    use ghosts_i2p::control::{Control, TorrentAction, TorrentStatus};
    let mut control = Control::local();
    let list =
        String::from_utf8(control.handle(br#"{"id":1,"method":"Torrents","params":{}}"#, 10))
            .unwrap();
    assert!(list.contains(r#""Torrents":[]"#), "{list}");
    assert!(list.contains(r#""Count":0"#), "{list}");

    control.set_torrent_statuses(vec![TorrentStatus {
        tunnel: "Torrents".to_owned(),
        id: 2,
        info_hash: "ab".repeat(20),
        name: "file.bin".to_owned(),
        status: 4,
        pending: false,
        downloaded: 10,
        total: 20,
        uploaded: 3,
        peers: 4,
        trackers: 2,
        dht: true,
    }]);
    let list = String::from_utf8(control.handle(
        br#"{"id":2,"method":"Torrents","params":{"Action":"list"}}"#,
        11,
    ))
    .unwrap();
    assert!(list.contains(r#""name":"file.bin""#), "{list}");
    assert!(list.contains(r#""tunnel":"Torrents""#), "{list}");
    assert!(
        list.contains(r#""infoHash":"abababababababababababababababababababab""#),
        "{list}"
    );
    assert!(list.contains(r#""dht":true"#), "{list}");

    let take = |control: &mut Control, request: &str| -> Vec<TorrentAction> {
        let response = String::from_utf8(control.handle(request.as_bytes(), 20)).unwrap();
        assert!(response.contains(r#""Accepted":true"#), "{response}");
        control.take_torrent_actions()
    };
    assert_eq!(
        take(
            &mut control,
            r#"{"id":3,"method":"Torrents","params":{"Action":"start","Tunnel":"Torrents","Id":2}}"#
        ),
        vec![TorrentAction::Start {
            tunnel: "Torrents".to_owned(),
            id: 2
        }]
    );
    assert_eq!(
        take(
            &mut control,
            r#"{"id":4,"method":"Torrents","params":{"Action":"stop","Tunnel":"Torrents","Id":2}}"#
        ),
        vec![TorrentAction::Stop {
            tunnel: "Torrents".to_owned(),
            id: 2
        }]
    );
    assert_eq!(
        take(
            &mut control,
            r#"{"id":5,"method":"Torrents","params":{"Action":"verify","Tunnel":"Torrents","Id":2}}"#
        ),
        vec![TorrentAction::Verify {
            tunnel: "Torrents".to_owned(),
            id: 2
        }]
    );
    assert_eq!(
        take(
            &mut control,
            r#"{"id":6,"method":"Torrents","params":{"Action":"reannounce","Tunnel":"Torrents","Id":2}}"#
        ),
        vec![TorrentAction::Reannounce {
            tunnel: "Torrents".to_owned(),
            id: 2
        }]
    );
    assert_eq!(
        take(
            &mut control,
            r#"{"id":7,"method":"Torrents","params":{"Action":"remove","Tunnel":"Torrents","Id":2}}"#
        ),
        vec![TorrentAction::Remove {
            tunnel: "Torrents".to_owned(),
            id: 2
        }]
    );
    let magnet = "magnet:?xt=urn:btih:0102030405060708090a0b0c0d0e0f1011121314";
    assert_eq!(
        take(
            &mut control,
            &format!(
                r#"{{"id":8,"method":"Torrents","params":{{"Action":"add-magnet","Tunnel":"Torrents","Magnet":"{magnet}"}}}}"#
            )
        ),
        vec![TorrentAction::AddMagnet {
            tunnel: "Torrents".to_owned(),
            magnet: magnet.to_owned()
        }]
    );
    assert_eq!(
        take(
            &mut control,
            r#"{"id":9,"method":"Torrents","params":{"Action":"add-tracker","Tunnel":"Torrents","Tracker":"http://tracker.i2p/announce"}}"#
        ),
        vec![TorrentAction::AddTracker {
            tunnel: "Torrents".to_owned(),
            tracker: "http://tracker.i2p/announce".to_owned()
        }]
    );
    assert_eq!(
        take(
            &mut control,
            r#"{"id":10,"method":"Torrents","params":{"Action":"set-dht","Tunnel":"Torrents","Enabled":false}}"#
        ),
        vec![TorrentAction::SetDht {
            tunnel: "Torrents".to_owned(),
            enabled: false
        }]
    );

    for bad in [
        r#"{"id":11,"method":"Torrents","params":{"Action":"start","Tunnel":"","Id":2}}"#,
        r#"{"id":12,"method":"Torrents","params":{"Action":"start","Tunnel":"Torrents","Id":0}}"#,
        r#"{"id":13,"method":"Torrents","params":{"Action":"add-magnet","Tunnel":"Torrents","Magnet":"magnet:bad"}}"#,
        r#"{"id":14,"method":"Torrents","params":{"Action":"unknown"}}"#,
    ] {
        let response = String::from_utf8(control.handle(bad.as_bytes(), 30)).unwrap();
        assert!(
            response.contains(r#""error":"#) && !response.contains(r#""error":null"#),
            "{response}"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn control_tunnel_config_actions_validate_and_queue() {
    use ghosts_i2p::control::{
        Control, TunnelConfigAction, TunnelConfigSectionStatus, TunnelConfigView,
    };
    let mut control = Control::local();
    let list = String::from_utf8(control.handle(
        br#"{"id":1,"method":"TunnelConfig","params":{"Action":"list"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        list.contains(r#""TunnelConfig":{"Configured":false,"Sections":[],"LastOk":null"#),
        "{list}"
    );
    let add = String::from_utf8(control.handle(
        br#"{"id":2,"method":"TunnelConfig","params":{"Action":"add","Name":"web","Kind":"client","Address":"127.0.0.1","ListenPort":16668,"Endpoint":"example.i2p","EndpointPort":80,"Keys":"","AccessList":[],"InboundLength":2,"OutboundLength":4,"InboundQuantity":3,"OutboundQuantity":6,"Profile":2,"MaxWindow":256,"CloseIdleMs":5000,"NewDestOnResume":true,"Extra":"latency.max=500\ni2p.streaming.profile=2"}}"#,
        10,
    ))
    .unwrap();
    assert!(add.contains(r#""Accepted":true"#), "{add}");
    let actions = control.take_tunnel_config_actions();
    assert_eq!(actions.len(), 1);
    match &actions[0] {
        TunnelConfigAction::Add(input) => {
            assert_eq!(input.name, "web");
            assert_eq!(input.kind, "client");
            assert_eq!(input.listen_port, 16668);
            assert_eq!(input.endpoint, "example.i2p");
            assert_eq!(input.endpoint_port, 80);
            assert_eq!(input.profile, 2);
            assert_eq!(input.max_window, 256);
            assert_eq!(input.close_idle_ms, 5000);
            assert!(input.new_dest_on_resume);
            assert_eq!(input.extra, "latency.max=500\ni2p.streaming.profile=2");
        }
        other => panic!("unexpected action {other:?}"),
    }
    let peer = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    let server = format!(
        r#"{{"id":3,"method":"TunnelConfig","params":{{"Action":"update","Name":"srv","Kind":"server","ListenPort":9001,"Endpoint":"127.0.0.1","EndpointPort":8080,"Keys":"server.keys","AccessList":["{peer}"]}}}}"#
    );
    let update = String::from_utf8(control.handle(server.as_bytes(), 10)).unwrap();
    assert!(update.contains(r#""Accepted":true"#), "{update}");
    assert!(matches!(
        control.take_tunnel_config_actions().as_slice(),
        [TunnelConfigAction::Update(_)]
    ));
    let remove = String::from_utf8(control.handle(
        br#"{"id":4,"method":"TunnelConfig","params":{"Action":"remove","Name":"web"}}"#,
        10,
    ))
    .unwrap();
    assert!(remove.contains(r#""Accepted":true"#), "{remove}");
    assert_eq!(
        control.take_tunnel_config_actions(),
        vec![TunnelConfigAction::Remove { name: "web".into() }]
    );
    let server_no_keys = String::from_utf8(control.handle(
        br#"{"id":5,"method":"TunnelConfig","params":{"Action":"add","Name":"srv","Kind":"server","ListenPort":9001,"Endpoint":"127.0.0.1","EndpointPort":8080}}"#,
        10,
    ))
    .unwrap();
    assert!(
        server_no_keys.contains("Keys is required for a server section"),
        "{server_no_keys}"
    );
    let client_acl = format!(
        r#"{{"id":6,"method":"TunnelConfig","params":{{"Action":"add","Name":"web","Kind":"client","ListenPort":16668,"Endpoint":"example.i2p","EndpointPort":80,"AccessList":["{peer}"]}}}}"#
    );
    let client_acl = String::from_utf8(control.handle(client_acl.as_bytes(), 10)).unwrap();
    assert!(
        client_acl.contains("AccessList requires a server section"),
        "{client_acl}"
    );
    let server_resume = String::from_utf8(control.handle(
        br#"{"id":7,"method":"TunnelConfig","params":{"Action":"add","Name":"srv","Kind":"server","ListenPort":9001,"Endpoint":"127.0.0.1","EndpointPort":8080,"Keys":"server.keys","NewDestOnResume":true}}"#,
        10,
    ))
    .unwrap();
    assert!(
        server_resume.contains("NewDestOnResume requires a client section"),
        "{server_resume}"
    );
    let client_resume = String::from_utf8(control.handle(
        br#"{"id":8,"method":"TunnelConfig","params":{"Action":"add","Name":"web","Kind":"client","ListenPort":16668,"Endpoint":"example.i2p","EndpointPort":80,"NewDestOnResume":true}}"#,
        10,
    ))
    .unwrap();
    assert!(
        client_resume.contains("NewDestOnResume requires nonzero CloseIdleMs"),
        "{client_resume}"
    );
    let bad_name = String::from_utf8(control.handle(
        br#"{"id":9,"method":"TunnelConfig","params":{"Action":"remove","Name":"bad name"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        bad_name.contains("Invalid tunnel section name"),
        "{bad_name}"
    );
    let bad_extra = String::from_utf8(control.handle(
        br#"{"id":10,"method":"TunnelConfig","params":{"Action":"add","Name":"web","Kind":"client","ListenPort":16668,"Endpoint":"example.i2p","EndpointPort":80,"Extra":"not-an-option"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        bad_extra.contains("Invalid Extra tunnel option line"),
        "{bad_extra}"
    );
    let bad_profile = String::from_utf8(control.handle(
        br#"{"id":11,"method":"TunnelConfig","params":{"Action":"add","Name":"web","Kind":"client","ListenPort":16668,"Endpoint":"example.i2p","EndpointPort":80,"Profile":3}}"#,
        10,
    ))
    .unwrap();
    assert!(bad_profile.contains("Invalid Profile"), "{bad_profile}");
    control.set_tunnel_config(TunnelConfigView {
        configured: true,
        sections: vec![TunnelConfigSectionStatus {
            name: "web".into(),
            kind: "client".into(),
            summary: "client 127.0.0.1:16668 -> example.i2p:80".into(),
        }],
        last_ok: None,
        last_message: String::new(),
    });
    let snapshot =
        String::from_utf8(control.handle(br#"{"id":12,"method":"StateSnapshot","params":{}}"#, 10))
            .unwrap();
    assert!(
        snapshot.contains(
            r#""TunnelConfig":{"Configured":true,"Sections":[{"name":"web","kind":"client","summary":"client 127.0.0.1:16668 -> example.i2p:80"}],"LastOk":null"#
        ),
        "{snapshot}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn control_netdb_routers_pages_filters_and_validates() {
    use ghosts_i2p::control::{Control, NetDbRouterStatus};
    let mut control = Control::local();
    control.set_netdb_router_statuses(vec![
        NetDbRouterStatus {
            router: "aa".repeat(32),
            country: "DE".into(),
            country_name: "Germany".into(),
            caps: "Rf".into(),
            version: "0.9.71".into(),
            endpoint: "ntcp2 8.8.8.8:4567".into(),
            addresses: 2,
            age_seconds: 120,
            floodfill: true,
            connected: true,
        },
        NetDbRouterStatus {
            router: "bb".repeat(32),
            country: "US".into(),
            country_name: "United States".into(),
            caps: "R".into(),
            version: "0.9.70".into(),
            endpoint: "ssu2 8.8.4.4:4567".into(),
            addresses: 1,
            age_seconds: 3600,
            floodfill: false,
            connected: false,
        },
        NetDbRouterStatus {
            router: "cc".repeat(32),
            country: "Unknown".into(),
            country_name: "Unknown".into(),
            caps: "R".into(),
            version: String::new(),
            endpoint: String::new(),
            addresses: 0,
            age_seconds: 60,
            floodfill: false,
            connected: false,
        },
    ]);
    let page = String::from_utf8(control.handle(
        br#"{"id":1,"method":"NetDbRouters","params":{"Search":"","Kind":"all","Offset":1,"Limit":1}}"#,
        10,
    ))
    .unwrap();
    assert!(page.contains(r#""Total":3"#), "{page}");
    assert!(page.contains(r#""Matched":3"#), "{page}");
    assert!(page.contains(r#""Offset":1"#), "{page}");
    assert!(page.contains(r#""Floodfills":1"#), "{page}");
    assert!(page.contains(r#""Countries":2"#), "{page}");
    assert!(page.contains(r#""router":"bbbb"#), "{page}");
    assert!(!page.contains(r#""router":"aaaa"#), "{page}");
    let floodfills = String::from_utf8(control.handle(
        br#"{"id":2,"method":"NetDbRouters","params":{"Search":"germany","Kind":"floodfill","Offset":0,"Limit":100}}"#,
        10,
    ))
    .unwrap();
    assert!(floodfills.contains(r#""Matched":1"#), "{floodfills}");
    assert!(
        floodfills.contains(r#""countryName":"Germany""#),
        "{floodfills}"
    );
    assert!(floodfills.contains(r#""connected":true"#), "{floodfills}");
    let connected = String::from_utf8(control.handle(
        br#"{"id":3,"method":"NetDbRouters","params":{"Kind":"connected"}}"#,
        10,
    ))
    .unwrap();
    assert!(connected.contains(r#""Matched":1"#), "{connected}");
    let bad_kind = String::from_utf8(control.handle(
        br#"{"id":4,"method":"NetDbRouters","params":{"Kind":"bogus"}}"#,
        10,
    ))
    .unwrap();
    assert!(bad_kind.contains("Invalid NetDb kind filter"), "{bad_kind}");
    let bad_limit = String::from_utf8(control.handle(
        br#"{"id":5,"method":"NetDbRouters","params":{"Limit":201}}"#,
        10,
    ))
    .unwrap();
    assert!(bad_limit.contains("Invalid NetDb limit"), "{bad_limit}");
    // Cached NetDb changes do not disturb StateSnapshot revision checks.
    let snapshot =
        String::from_utf8(control.handle(br#"{"id":6,"method":"StateSnapshot","params":{}}"#, 10))
            .unwrap();
    let revision = snapshot
        .split("\"Revision\":")
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .unwrap()
        .to_owned();
    control.set_netdb_router_statuses(Vec::new());
    let since = format!(r#"{{"id":7,"method":"StateSnapshot","params":{{"Since":{revision}}}}}"#);
    let unchanged = String::from_utf8(control.handle(since.as_bytes(), 10)).unwrap();
    assert!(unchanged.contains(r#""Unchanged":true"#), "{unchanged}");
}

#[cfg(target_os = "linux")]
#[test]
fn control_geoip_actions_validate_and_queue() {
    use ghosts_i2p::control::{Control, GeoIpAction};
    let mut control = Control::local();
    let load = String::from_utf8(control.handle(
        br#"{"id":1,"method":"GeoIp","params":{"Action":"load","Path":"/tmp/ghosts-i2p-geoip"}}"#,
        10,
    ))
    .unwrap();
    assert!(load.contains(r#""Accepted":true"#), "{load}");
    assert_eq!(
        control.take_geoip_actions(),
        vec![GeoIpAction::Load {
            path: "/tmp/ghosts-i2p-geoip".into()
        }]
    );
    let clear = String::from_utf8(control.handle(
        br#"{"id":2,"method":"GeoIp","params":{"Action":"clear"}}"#,
        10,
    ))
    .unwrap();
    assert!(clear.contains(r#""Accepted":true"#), "{clear}");
    assert_eq!(control.take_geoip_actions(), vec![GeoIpAction::Clear]);
    let relative = String::from_utf8(control.handle(
        br#"{"id":3,"method":"GeoIp","params":{"Action":"load","Path":"relative/geoip"}}"#,
        10,
    ))
    .unwrap();
    assert!(relative.contains("Invalid Path"), "{relative}");
    let bad_action = String::from_utf8(control.handle(
        br#"{"id":4,"method":"GeoIp","params":{"Action":"other"}}"#,
        10,
    ))
    .unwrap();
    assert!(
        bad_action.contains("Unsupported GeoIp action"),
        "{bad_action}"
    );
}
