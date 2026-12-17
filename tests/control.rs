#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn control_auth_echo_tokens_limits_and_shutdown() {
    use ghosts::control::Control;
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

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn control_runtime_status_reports_live_metrics() {
    use ghosts::control::{Control, RuntimeStats};
    let mut control = Control::local();
    control.set_router_info("0.1.0-dev", "live", 77);
    control.set_runtime_stats(RuntimeStats {
        peers: 3,
        ntcp_connections: 2,
        outbound_tunnels: 1,
        inbound_tunnels: 1,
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
        r#""InboundTunnels":1"#,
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
    ] {
        assert!(out.contains(expected), "missing {expected} in {out}");
    }
    assert!(out.contains(r#""error":null"#));
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn control_reference_method_matrix_and_live_bandwidth_update() {
    use ghosts::control::{Control, RuntimeStats};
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
    control.set_local_destinations(vec![ghosts::control::LocalDestinationStatus {
        address: "abcd.b32.i2p".into(),
        aliases: vec!["abcd.b32.i2p".into(), "site.i2p".into()],
        leasesets: vec![ghosts::control::LeaseSetStatus {
            address: "abcd.b32.i2p".into(),
            store_type: 3,
            enc_type: 4,
        }],
        streams: vec![ghosts::control::StreamStatus {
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

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn control_config_snapshot_and_reload_request_are_bounded() {
    use ghosts::control::{ConfigView, Control};
    let mut control = Control::local();
    control.set_config_snapshot(ConfigView {
        bandwidth_kbps: 64,
        log_level: "warn".into(),
        share: 100,
        ntp_enabled: false,
        ntp_interval_hours: 72,
        ntp_servers: vec!["127.0.0.2:123".into()],
        config_path_configured: true,
    });
    let out =
        String::from_utf8(control.handle(br#"{"id":1,"method":"ConfigGet","params":{}}"#, 10))
            .unwrap();
    assert!(out.contains(r#""BandwidthKbps":64"#), "{out}");
    assert!(out.contains(r#""LogLevel":"warn""#), "{out}");
    assert!(out.contains(r#""ConfigPathConfigured":true"#), "{out}");
    assert!(out.contains(r#""NtpServers":["127.0.0.2:123"]"#), "{out}");
    assert!(out.contains(r#""LastReload":null"#), "{out}");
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
}
