#![cfg(target_os = "linux")]
#[path = "../crates/ghosts-i2p-core/tests/support/storage_fixture.rs"]
mod support;
use ghosts_i2p::live::{LiveNode, LiveSettings};
use ghosts_i2p_core::{
    config::RouterConfig,
    storage::DataDir,
    time::{Clock, SystemClock},
    wire::{Hash32, MessageId, RouterHash},
};
use ghosts_i2p_protocol::i2np::{
    Kind, Lookup, LookupKind, Message, Payload, StoreRecord, database_store,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};
use support::Fixture;

fn test_config() -> RouterConfig {
    RouterConfig {
        floodfill: false,
        http_enabled: false,
        httpproxy_enabled: false,
        socksproxy_enabled: false,
        sam_enabled: false,
        ssu2_enabled: false,
        upnp_enabled: false,
        addressbook_default_url: None,
        addressbook_subscriptions: Vec::new(),
        ..Default::default()
    }
}

fn live_node(tmp: &Fixture, name: &str, network: u8) -> LiveNode {
    let config = RouterConfig {
        network_id: network,
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), name).unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let settings = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        // RouterInfo public address policy rejects loopback; tests dial the
        // real loopback listener while advertising a synthetic public address.
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    LiveNode::new(router, &config, settings, None).unwrap()
}

fn drive(
    a: &mut LiveNode,
    b: &mut LiveNode,
    timeout: Duration,
    mut condition: impl FnMut(&mut LiveNode, &mut LiveNode) -> bool,
) {
    let deadline = Instant::now() + timeout;
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if condition(a, b) {
            return;
        }
        assert!(Instant::now() < deadline, "live poll condition timed out");
    }
}

#[test]
fn transport_configuration_controls_publication_mtu_and_firewalled_state() {
    use ghosts_i2p_protocol::router_info::{RouterInfo, Transport};
    let tmp = Fixture::new();
    let make = |name: &str, settings: LiveSettings| {
        let config = RouterConfig {
            network_id: 2,
            ..test_config()
        };
        let router = ghosts_i2p::router::Router::initialize(
            DataDir::create(tmp.path(), name).unwrap(),
            &config,
            SystemClock::default().wall().unwrap(),
        )
        .unwrap();
        LiveNode::new(router, &config, settings, None).unwrap()
    };
    let mut disabled = make(
        "disabled-transport",
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            ntcp_enabled: false,
            ..LiveSettings::default()
        },
    );
    assert!(disabled.ntcp_listener_addr().is_none());
    assert!(
        disabled
            .connect(disabled.descriptor().to_vec(), disabled.listener_addr())
            .is_err()
    );
    let disabled_info = RouterInfo::parse(disabled.descriptor()).unwrap();
    assert!(disabled_info.addresses().is_empty());
    assert_eq!(disabled_info.options().get("caps").copied(), Some("LU"));

    let unpublished = make(
        "unpublished-transport",
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ntcp_published: false,
            ..LiveSettings::default()
        },
    );
    assert!(unpublished.ntcp_listener_addr().is_some());
    let unpublished_info = RouterInfo::parse(unpublished.descriptor()).unwrap();
    assert!(unpublished_info.addresses().is_empty());
    assert_eq!(unpublished_info.options().get("caps").copied(), Some("LU"));

    let ssu2_only = make(
        "ssu2-transport-config",
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            ntcp_published: false,
            ssu2_listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            ssu2_advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 33)), 0)),
            ssu2_mtu4: Some(1400),
            ssu2_firewalled4: true,
            ..LiveSettings::default()
        },
    );
    assert!(ssu2_only.ssu2_listener_addr().is_some());
    let info = RouterInfo::parse(ssu2_only.descriptor()).unwrap();
    assert_eq!(info.addresses().len(), 1);
    assert_eq!(info.addresses()[0].transport, Transport::Ssu2);
    assert_eq!(
        info.addresses()[0].options.get("mtu").copied(),
        Some("1400")
    );
    assert_eq!(
        ssu2_only.ssu2_reachability(false),
        Some(ghosts_i2p_transport::ssu2::reachability::ReachStatus::Firewalled)
    );
    assert_ne!(
        ssu2_only.ssu2_reachability(true),
        Some(ghosts_i2p_transport::ssu2::reachability::ReachStatus::Firewalled)
    );
}

#[test]
fn web_console_enforces_host_auth_webroot_and_serves_status() {
    use std::{
        io::{Read, Write},
        net::TcpStream,
    };
    let tmp = Fixture::new();
    let config = RouterConfig {
        network_id: 2,
        http_enabled: true,
        http_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        http_port: 0,
        http_auth: true,
        http_user: "viewer".to_owned(),
        http_pass: "secret".to_owned(),
        http_strict_headers: true,
        http_hostname: "console.test".to_owned(),
        http_webroot: "/console".to_owned(),
        http_show_total_tcsr: true,
        http_theme: "dark".to_owned(),
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "web-console").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut node = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let addr = node.web_console_addr().unwrap();
    let request = |node: &mut LiveNode, text: String| -> String {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream.write_all(text.as_bytes()).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).unwrap();
            let _ = tx.send(String::from_utf8_lossy(&response).into_owned());
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            node.poll_once(Duration::from_millis(2)).unwrap();
            if let Ok(response) = rx.try_recv() {
                return response;
            }
            assert!(Instant::now() < deadline, "web console response timed out");
        }
    };
    let get = |auth: bool, host: &str, path: &str, method: &str| {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\n{}Connection: close\r\n\r\n",
            if auth {
                "Authorization: Basic dmlld2VyOnNlY3JldA==\r\n"
            } else {
                ""
            }
        )
    };
    let unauthorized = request(&mut node, get(false, "console.test", "/console", "GET"));
    assert!(unauthorized.starts_with("HTTP/1.1 401 "), "{unauthorized}");
    assert!(unauthorized.contains("WWW-Authenticate: Basic"));
    let wrong_host = request(&mut node, get(true, "wrong.test", "/console", "GET"));
    assert!(wrong_host.starts_with("HTTP/1.1 400 "), "{wrong_host}");
    let missing = request(&mut node, get(true, "console.test", "/elsewhere", "GET"));
    assert!(missing.starts_with("HTTP/1.1 404 "), "{missing}");
    let ok = request(&mut node, get(true, "console.test", "/console", "GET"));
    assert!(ok.starts_with("HTTP/1.1 200 "), "{ok}");
    assert!(ok.contains("Ghosts-I2P Router"));
    assert!(ok.contains("Experimental software"));
    assert!(ok.contains("data-theme=\"dark\""));
    assert!(ok.contains("Total tunnel creation success rate"));
    let head = request(&mut node, get(true, "console.test", "/console", "HEAD"));
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert!(head.ends_with("\r\n\r\n"), "{head}");
    node.shutdown();
}

#[test]
fn torrent_tunnel_serves_live_rpc_and_web_with_directory_activation() {
    use ghosts_i2p_core::config::{ParseLimits, parse_torrent_tunnels};
    use std::{
        io::{Read, Write},
        net::TcpStream,
    };
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "torrent-live", 2);
    let data_root = tmp.path().join("torrent-live");
    let torrents_dir = tmp.path().join("torrents-data");
    let web_root = data_root.join("torrents").join("web");
    std::fs::create_dir_all(&torrents_dir).unwrap();
    std::fs::create_dir_all(&web_root).unwrap();
    std::fs::write(web_root.join("index.html"), b"<h1>live torrents</h1>").unwrap();
    {
        use ghosts_i2p_client::torrent::{Bencode, bencode_encode};
        use std::collections::BTreeMap;
        let data = vec![0u8; 16 * 1024];
        let piece_hash = ghosts_i2p_crypto::symmetric::hash::sha1(&data);
        let info = Bencode::Dict(BTreeMap::from([
            (b"length".to_vec(), Bencode::Int(data.len() as i64)),
            (b"name".to_vec(), Bencode::Bytes(b"live.bin".to_vec())),
            (b"piece length".to_vec(), Bencode::Int(16 * 1024)),
            (b"pieces".to_vec(), Bencode::Bytes(piece_hash.to_vec())),
        ]));
        let torrent =
            bencode_encode(&Bencode::Dict(BTreeMap::from([(b"info".to_vec(), info)]))).unwrap();
        std::fs::write(torrents_dir.join("live.torrent"), torrent).unwrap();
        std::fs::write(
            torrents_dir.join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.magnet"),
            b"dn=Magnet File\n",
        )
        .unwrap();
    }
    let probe = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let text = format!(
        "[Torrents]\ntype=torrents\ntorrentsdir={}\ntrackers=http://tracker.i2p/announce,udp://tracker.i2p:6969/announce\nrpcport={port}\nrpcpath=torrents\nrpcaddress=127.0.0.1\nrpcauth=true\nrpcuser=alice\nrpcpass=secret\n",
        torrents_dir.display()
    );
    let mut specs = parse_torrent_tunnels(&text, ParseLimits::default()).unwrap();
    specs[0].rpc_port = port;
    assert_eq!(node.torrent_tunnel_count(), 0);
    assert_eq!(node.enable_torrent_specs(&specs).unwrap(), 1);
    assert_eq!(node.torrent_tunnel_count(), 1);
    assert_eq!(node.torrent_dht_node_count(0), Some(0));
    node.poll_once(Duration::from_millis(1)).unwrap();
    assert_eq!(node.torrent_dht_torrent_count(0), Some(2));
    assert_eq!(node.torrent_tracker_task_count(), 4);
    assert_eq!(node.torrent_peer_task_count(), 0);
    assert_eq!(node.torrent_magnet_task_count(), 0);
    let addrs = node.torrent_rpc_server_addrs();
    assert_eq!(addrs.len(), 1);
    assert_eq!(addrs[0].ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let addr = addrs[0];
    let request = |node: &mut LiveNode, text: String| -> String {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream.write_all(text.as_bytes()).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).unwrap();
            let _ = tx.send(String::from_utf8_lossy(&response).into_owned());
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            node.poll_once(Duration::from_millis(2)).unwrap();
            if let Ok(response) = rx.try_recv() {
                return response;
            }
            assert!(Instant::now() < deadline, "torrent RPC response timed out");
        }
    };
    let post = |auth: bool, path: &str, body: &str| {
        format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            if auth {
                "Authorization: Basic YWxpY2U6c2VjcmV0\r\n"
            } else {
                ""
            },
            body.len()
        )
    };
    let unauthorized = request(
        &mut node,
        post(
            false,
            "/torrents/rpc",
            "{\"method\":\"session-get\",\"arguments\":{}}",
        ),
    );
    assert!(unauthorized.starts_with("HTTP/1.1 401 "), "{unauthorized}");
    assert!(unauthorized.contains("WWW-Authenticate: Basic"));
    let session = request(
        &mut node,
        post(
            true,
            "/torrents/rpc/",
            "{\"method\":\"session-get\",\"arguments\":{}}",
        ),
    );
    assert!(session.starts_with("HTTP/1.1 200 "), "{session}");
    assert!(session.contains("\"rpc-version\":17"), "{session}");
    assert!(
        session.contains(&torrents_dir.display().to_string()),
        "{session}"
    );
    let options = request(
        &mut node,
        "OPTIONS /anything HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
    );
    assert!(options.starts_with("HTTP/1.1 204 "), "{options}");
    assert!(options.contains("Access-Control-Allow-Methods: GET, POST, OPTIONS"));
    let web = request(
        &mut node,
        "GET /torrents/web/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
    );
    assert!(web.starts_with("HTTP/1.1 200 "), "{web}");
    assert!(web.ends_with("<h1>live torrents</h1>"), "{web}");
    assert!(web.contains("Server: i2pd torrents web"));
    let root_forbidden = request(
        &mut node,
        "GET /web/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
    );
    assert!(
        root_forbidden.starts_with("HTTP/1.1 403 "),
        "{root_forbidden}"
    );
    node.shutdown();
}

#[test]
fn real_tcp_loopback_ntcp2_handshake_and_verified_i2np_exchange() {
    let tmp = Fixture::new();
    let mut a = live_node(&tmp, "a", 2);
    let mut b = live_node(&tmp, "b", 2);
    let a_id = a.identity();
    let b_id = b.identity();
    assert_ne!(a_id, b_id);
    assert_ne!(a.listener_addr(), b.listener_addr());
    // The descriptors advertise the synthetic public address, not loopback.
    assert_ne!(a.descriptor(), b.descriptor());

    // Real nonblocking TCP connection to B's listener, with NTCP2 identities
    // and signed RouterInfos from the persistent router stores.
    let mut bad_remote = b.descriptor().to_vec();
    let last = bad_remote.len() - 1;
    bad_remote[last] ^= 1;
    assert!(a.connect(bad_remote, b.listener_addr()).is_err());
    let remote = b.descriptor().to_vec();
    let target = b.listener_addr();
    assert_eq!(a.connect(remote, target).unwrap(), b_id);
    drive(&mut a, &mut b, Duration::from_secs(5), |a, b| {
        a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id)
    });
    assert!(a.established_peers().contains(&b_id));
    assert!(b.established_peers().contains(&a_id));
    // The NTCP2 handshake's authenticated RouterInfo is admitted on both sides.
    assert_eq!(a.get_router(b_id).unwrap(), Some(b.descriptor().to_vec()));
    assert_eq!(b.get_router(a_id).unwrap(), Some(a.descriptor().to_vec()));
    assert!(a.router_count() >= 1 && b.router_count() >= 1);

    // Exchange a verified I2NP Data message through RouterEngine -> NTCP2
    // session -> real TCP loopback -> NTCP2 receive -> I2NP parse/decode.
    a.send_data(b_id, MessageId::new(42), b"hello ghosts-i2p")
        .unwrap();
    let mut got = Vec::new();
    drive(&mut a, &mut b, Duration::from_secs(5), |_, b| {
        got = b.take_received();
        !got.is_empty()
    });
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].peer, a_id);
    assert_eq!(got[0].kind, Kind::Data);
    assert_eq!(got[0].id, MessageId::new(42));
    assert_eq!(
        &got[0].payload[..4],
        &(b"hello ghosts-i2p".len() as u32).to_be_bytes()
    );
    assert_eq!(&got[0].payload[4..], b"hello ghosts-i2p");

    // Reverse direction too.
    b.send_data(a_id, MessageId::new(43), b"reply").unwrap();
    let mut got = Vec::new();
    drive(&mut a, &mut b, Duration::from_secs(5), |a, _| {
        got = a.take_received();
        !got.is_empty()
    });
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].peer, b_id);
    assert_eq!(got[0].id, MessageId::new(43));
    assert_eq!(&got[0].payload[4..], b"reply");
    let _ = a.take_received();
    let _ = b.take_received();

    // NetDb DatabaseStore publication and direct DatabaseLookup response.
    assert_eq!(a.publish_router_info(&[b_id]).unwrap(), 1);
    let mut stored = Vec::new();
    drive(&mut a, &mut b, Duration::from_secs(5), |_, b| {
        stored = b
            .take_received()
            .into_iter()
            .filter(|message| message.kind == Kind::DatabaseStore)
            .collect();
        !stored.is_empty()
    });
    assert_eq!(stored[0].peer, a_id);
    let message = Message::new(
        stored[0].kind,
        stored[0].id,
        stored[0].expires,
        &stored[0].payload,
    )
    .unwrap();
    let Payload::Store(store) = message.decode(stored[0].expires).unwrap() else {
        panic!("expected DatabaseStore");
    };
    let StoreRecord::Router(raw) = store.record else {
        panic!("expected RouterInfo record");
    };
    assert_eq!(raw, a.descriptor());
    assert_eq!(store.key, Hash32::from_bytes(*a_id.as_bytes()));

    // Direct RouterInfo lookup sent from A to B, answered by B's runtime.
    let lookup = Lookup {
        key: Hash32::from_bytes(*b_id.as_bytes()),
        from: a_id,
        kind: LookupKind::RouterInfo,
        tunnel: None,
        excluded: Vec::new(),
        encryption: None,
    };
    let payload = lookup.encode().unwrap();
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let lookup_message =
        Message::new(Kind::DatabaseLookup, MessageId::new(77), expires, &payload).unwrap();
    a.send_i2np(b_id, &lookup_message).unwrap();
    let mut answers = Vec::new();
    drive(&mut a, &mut b, Duration::from_secs(5), |a, _| {
        answers = a
            .take_received()
            .into_iter()
            .filter(|message| message.kind == Kind::DatabaseStore)
            .collect();
        !answers.is_empty()
    });
    assert_eq!(answers[0].peer, b_id);
    let response_payload = Message::new(
        Kind::DatabaseStore,
        answers[0].id,
        answers[0].expires,
        &answers[0].payload,
    )
    .unwrap();
    let Payload::Store(store) = response_payload.decode(answers[0].expires).unwrap() else {
        panic!("expected DatabaseStore response");
    };
    let StoreRecord::Router(raw) = store.record else {
        panic!("expected RouterInfo response");
    };
    assert_eq!(raw, b.descriptor());

    a.shutdown();
    b.shutdown();
}

#[test]
fn live_node_serves_bounded_unix_control_requests_in_poll_loop() {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "ctl", 2);
    let socket = tmp.path().join("live-control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    node.attach_control_socket(listener).unwrap();
    let mut client = UnixStream::connect(&socket).unwrap();
    client.set_nonblocking(true).unwrap();
    let request = concat!(
        "{\"id\":1,\"method\":\"RouterInfo\",\"params\":{}}\n",
        "{\"id\":2,\"method\":\"RouterManager\",\"params\":{\"Shutdown\":null}}\n"
    );
    client.write_all(request.as_bytes()).unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut response = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        node.poll_once(Duration::from_millis(5)).unwrap();
        let mut chunk = [0u8; 4096];
        match client.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => response.extend_from_slice(&chunk[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("client read failed: {error}"),
        }
        if Instant::now() >= deadline {
            panic!("control response timed out");
        }
    }
    let text = String::from_utf8(response).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert!(text.lines().next().unwrap().contains("\"error\":null"));
    assert!(text.contains("\"Status\":\"live\""));
    assert!(text.lines().nth(1).unwrap().contains("\"error\":null"));
    assert!(node.shutdown_requested());
    node.shutdown();
}

#[test]
fn live_node_imports_and_rejects_router_info_records() {
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "seed", 2);
    let before = node.router_count();
    let keys = ghosts_i2p_protocol::identity::PrivateKeys::generate(
        ghosts_i2p_protocol::identity::KeyRole::Router,
    )
    .unwrap();
    let wall = SystemClock::default().wall().unwrap();
    let record = ghosts_i2p_protocol::router_info::build_unpublished(
        &keys,
        wall,
        2,
        &ghosts_i2p_protocol::router_info::Options::new(),
    )
    .unwrap();
    let id =
        ghosts_i2p_core::wire::RouterHash::from_bytes(*keys.identity().ident_hash().as_bytes());
    node.import_router_info(&record).unwrap();
    assert_eq!(node.router_count(), before + 1);
    assert_eq!(node.get_router(id).unwrap(), Some(record.clone()));
    // Wrong network record is rejected by the envelope gate.
    let wrong = ghosts_i2p_protocol::router_info::build_unpublished(
        &keys,
        wall,
        3,
        &ghosts_i2p_protocol::router_info::Options::new(),
    )
    .unwrap();
    assert!(node.import_router_info(&wrong).is_err());
    // Storage of a malformed record fails closed.
    assert!(node.import_router_info(b"not a router").is_err());
    let _ = database_store;
    node.shutdown();
}

#[test]
fn unpublished_nat_router_with_transport_stub_completes_outbound_ntcp2() {
    use ghosts_i2p_core::storage::DataDir;
    use ghosts_i2p_protocol::router_info::{RouterInfo, Transport};
    let tmp = Fixture::new();
    let config = RouterConfig {
        network_id: 2,
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "nat-initiator").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut a = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: None,
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let info = RouterInfo::parse(a.descriptor()).unwrap();
    assert_eq!(info.capabilities(), Some("LU"));
    let ntcp = info
        .addresses()
        .iter()
        .find(|address| address.transport == Transport::Ntcp2)
        .unwrap();
    assert_eq!(ntcp.options.get("caps").copied(), Some("4"));
    assert!(!ntcp.options.contains_key("host"));
    assert!(!ntcp.options.contains_key("port"));
    assert!(!ntcp.options.contains_key("i"));
    let mut b = live_node(&tmp, "nat-responder", 2);
    let a_id = a.identity();
    let b_id = b.identity();
    assert_eq!(
        a.connect(b.descriptor().to_vec(), b.listener_addr())
            .unwrap(),
        b_id
    );
    drive(&mut a, &mut b, Duration::from_secs(5), |a, b| {
        a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id)
    });
    assert!(a.established_peers().contains(&b_id));
    assert!(b.established_peers().contains(&a_id));
    assert!(b.get_router(a_id).unwrap().is_some());
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_router_info_refresh_preserves_ntcp2_address_and_advertises_update() {
    let tmp = Fixture::new();
    let mut a = live_node(&tmp, "refresh-a", 2);
    let mut b = live_node(&tmp, "refresh-b", 2);
    let a_id = a.identity();
    let b_id = b.identity();
    let before_desc = a.descriptor().to_vec();
    let before = ghosts_i2p_protocol::router_info::RouterInfo::parse(&before_desc).unwrap();
    let before_addresses: Vec<_> = before
        .addresses()
        .iter()
        .map(|address| {
            (
                address.cost,
                address.expires,
                format!("{:?}", address.transport),
                address
                    .options
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect::<std::collections::BTreeMap<_, _>>(),
            )
        })
        .collect();
    assert_eq!(before_addresses.len(), 1);
    assert!(before.addresses()[0].options.contains_key("host"));
    a.connect(b.descriptor().to_vec(), b.listener_addr())
        .unwrap();
    drive(&mut a, &mut b, Duration::from_secs(5), |a, b| {
        a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id)
    });
    let _ = a.take_received();
    let _ = b.take_received();
    std::thread::sleep(Duration::from_millis(5));
    assert!(a.refresh_local_info().unwrap());
    let after_desc = a.descriptor().to_vec();
    let after = ghosts_i2p_protocol::router_info::RouterInfo::parse(&after_desc).unwrap();
    assert!(after.published() > before.published());
    let after_addresses: Vec<_> = after
        .addresses()
        .iter()
        .map(|address| {
            (
                address.cost,
                address.expires,
                format!("{:?}", address.transport),
                address
                    .options
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect::<std::collections::BTreeMap<_, _>>(),
            )
        })
        .collect();
    assert_eq!(before_addresses, after_addresses);
    let mut updates = Vec::new();
    drive(&mut a, &mut b, Duration::from_secs(5), |_, b| {
        updates = b
            .take_received()
            .into_iter()
            .filter(|message| message.kind == Kind::DatabaseStore)
            .collect();
        !updates.is_empty()
    });
    assert_eq!(updates[0].peer, a_id);
    // Refresh again is a no-op at the same timestamp (or still preserves).
    let refreshed = b.get_router(a_id).unwrap().unwrap();
    assert_eq!(refreshed, a.descriptor().to_vec());
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_router_cache_persists_across_restart() {
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "persist", 2);
    let keys = ghosts_i2p_protocol::identity::PrivateKeys::generate(
        ghosts_i2p_protocol::identity::KeyRole::Router,
    )
    .unwrap();
    let id =
        ghosts_i2p_core::wire::RouterHash::from_bytes(*keys.identity().ident_hash().as_bytes());
    let wall = SystemClock::default().wall().unwrap();
    let record = ghosts_i2p_protocol::router_info::build_unpublished(
        &keys,
        wall,
        2,
        &ghosts_i2p_protocol::router_info::Options::new(),
    )
    .unwrap();
    node.import_router_info(&record).unwrap();
    assert!(node.get_router(id).unwrap().is_some());
    let destination = node.create_local_destination().unwrap();
    assert_eq!(node.local_destination_count(), 1);
    node.shutdown();
    // Wait past the possible 1 ms forward publication timestamp.
    std::thread::sleep(Duration::from_millis(5));
    let config = RouterConfig {
        network_id: 2,
        ..test_config()
    };
    let now = SystemClock::default().wall().unwrap();
    let router = ghosts_i2p::router::Router::resume(
        DataDir::open(&tmp.path().join("persist")).unwrap(),
        &config,
        now,
    )
    .unwrap();
    let mut reopened = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: None,
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(reopened.get_router(id).unwrap(), Some(record));
    assert!(reopened.router_count() >= 1);
    assert_eq!(reopened.local_destination_count(), 1);
    let body = reopened.build_local_leaseset(destination).unwrap();
    let set = ghosts_i2p_protocol::lease_set::LeaseSet::parse(
        ghosts_i2p_protocol::lease_set::STANDARD,
        &body,
    )
    .unwrap();
    assert_eq!(
        set.identity().ident_hash().as_bytes(),
        destination.as_bytes()
    );
    reopened.shutdown();
}

#[test]
fn live_persistence_options_restore_profiles_and_address_book() {
    use ghosts_i2p_protocol::identity::{KeyRole, PrivateKeys};
    use ghosts_i2p_protocol::router_info::{Options, build_unpublished};
    let tmp = Fixture::new();
    let config = RouterConfig {
        network_id: 2,
        ..test_config()
    };
    let now = SystemClock::default().wall().unwrap();
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "persistcfg").unwrap(),
        &config,
        now,
    )
    .unwrap();
    let settings = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut node = LiveNode::new(router, &config, settings.clone(), None).unwrap();
    let destination = node.create_local_destination().unwrap();
    let destination_text = sam_b64(node.local_destination_public(destination).unwrap());
    let hosts_path = tmp.path().join("persist-hosts.txt");
    std::fs::write(&hosts_path, format!("bob.i2p={destination_text}\n")).unwrap();
    assert_eq!(node.load_hosts_file(&hosts_path).unwrap(), 1);
    let peer_keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let peer_id = ghosts_i2p_core::wire::RouterHash::from_bytes(
        *peer_keys.identity().ident_hash().as_bytes(),
    );
    let wall = SystemClock::default().wall().unwrap();
    let record = build_unpublished(&peer_keys, wall, 2, &Options::new()).unwrap();
    node.import_router_info(&record).unwrap();
    assert_eq!(
        node.peer_profile_status(peer_id).unwrap(),
        ghosts_i2p_netdb::profiles::Status::Eligible
    );
    node.shutdown();
    std::thread::sleep(Duration::from_millis(5));
    let now = SystemClock::default().wall().unwrap();
    let router = ghosts_i2p::router::Router::resume(
        DataDir::open(&tmp.path().join("persistcfg")).unwrap(),
        &config,
        now,
    )
    .unwrap();
    let mut reopened = LiveNode::new(router, &config, settings.clone(), None).unwrap();
    assert_eq!(
        reopened.address_book_mut().resolve("bob.i2p").unwrap(),
        Some(ghosts_i2p_core::wire::DestinationHash::from_bytes(
            *destination.as_bytes()
        ))
    );
    assert_eq!(
        reopened.peer_profile_status(peer_id).unwrap(),
        ghosts_i2p_netdb::profiles::Status::Eligible
    );
    reopened.shutdown();

    // Disabled persistence neither restores nor writes profile/address records.
    let disabled = RouterConfig {
        network_id: 2,
        persist_profiles: false,
        persist_addressbook: false,
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "persistoff").unwrap(),
        &disabled,
        now,
    )
    .unwrap();
    let mut off = LiveNode::new(router, &disabled, settings.clone(), None).unwrap();
    let destination = off.create_local_destination().unwrap();
    let destination_text = sam_b64(off.local_destination_public(destination).unwrap());
    std::fs::write(&hosts_path, format!("bob.i2p={destination_text}\n")).unwrap();
    assert_eq!(off.load_hosts_file(&hosts_path).unwrap(), 1);
    let wall = SystemClock::default().wall().unwrap();
    let record = build_unpublished(&peer_keys, wall, 2, &Options::new()).unwrap();
    off.import_router_info(&record).unwrap();
    assert_eq!(
        off.peer_profile_status(peer_id).unwrap(),
        ghosts_i2p_netdb::profiles::Status::Eligible
    );
    off.shutdown();
    std::thread::sleep(Duration::from_millis(5));
    let now = SystemClock::default().wall().unwrap();
    let router = ghosts_i2p::router::Router::resume(
        DataDir::open(&tmp.path().join("persistoff")).unwrap(),
        &config,
        now,
    )
    .unwrap();
    let mut off_reopened = LiveNode::new(router, &config, settings, None).unwrap();
    assert_eq!(
        off_reopened.address_book_mut().resolve("bob.i2p").unwrap(),
        None
    );
    assert_eq!(
        off_reopened.peer_profile_status(peer_id).unwrap(),
        ghosts_i2p_netdb::profiles::Status::Unknown
    );
    off_reopened.shutdown();
}

#[test]
fn live_trust_routers_restricts_outbound_and_inbound_peers() {
    let tmp = Fixture::new();
    let mut trusted = live_node(&tmp, "trust-trusted", 2);
    let mut untrusted = live_node(&tmp, "trust-untrusted", 2);
    let trusted_id = trusted.identity();
    let untrusted_id = untrusted.identity();
    let trusted_record = trusted.descriptor().to_vec();
    let untrusted_record = untrusted.descriptor().to_vec();
    let trusted_addr = trusted.listener_addr();
    let untrusted_addr = untrusted.listener_addr();
    let config = RouterConfig {
        network_id: 2,
        trust_enabled: true,
        trust_hidden: true,
        trust_routers: vec![trusted_id],
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "trust-restricted").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut a = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    assert!(a.trust_restricted());
    assert_ne!(trusted_id, untrusted_id);
    assert!(matches!(
        a.connect(untrusted_record, untrusted_addr),
        Err(ghosts_i2p::live::LiveError::Untrusted)
    ));
    let _ = a.connect(trusted_record, trusted_addr).unwrap();
    let a_id = a.identity();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        trusted.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&trusted_id)
            && trusted.established_peers().contains(&a_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "trusted NTCP2 handshake timed out"
        );
    }
    assert_eq!(a.publish_router_info(&[trusted_id]).unwrap(), 0);
    assert!(matches!(
        a.publish_router_info_tracked(trusted_id),
        Err(ghosts_i2p::live::LiveError::HiddenRouter)
    ));
    assert!(!a.publication_pending());
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let store = database_store(0, a.descriptor(), None).unwrap();
    let message = Message::new(Kind::DatabaseStore, MessageId::new(75), expires, &store).unwrap();
    assert!(matches!(
        a.send_i2np(trusted_id, &message),
        Err(ghosts_i2p::live::LiveError::HiddenRouter)
    ));
    let lookup = Lookup {
        key: Hash32::from_bytes(*a_id.as_bytes()),
        from: trusted_id,
        kind: LookupKind::RouterInfo,
        tunnel: None,
        excluded: vec![],
        encryption: None,
    }
    .encode()
    .unwrap();
    let message = Message::new(Kind::DatabaseLookup, MessageId::new(76), expires, &lookup).unwrap();
    trusted.send_i2np(a_id, &message).unwrap();
    drive(&mut trusted, &mut a, Duration::from_secs(5), |peer, _| {
        let replies = peer.take_received();
        assert!(!replies.iter().any(|m| m.kind == Kind::DatabaseStore));
        replies.iter().any(|m| m.kind == Kind::DatabaseSearchReply)
    });
    let _ = untrusted
        .connect(a.descriptor().to_vec(), a.listener_addr())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        untrusted.poll_once(Duration::from_millis(2)).unwrap();
        trusted.poll_once(Duration::from_millis(2)).unwrap();
        let peers = a.established_peers();
        if peers.len() == 1
            && peers[0] == trusted_id
            && a.connection_count() == 1
            && untrusted.connection_count() == 0
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "untrusted inbound NTCP2 session was not rejected"
        );
    }
    assert!(!untrusted.established_peers().contains(&a_id));
    a.shutdown();
    trusted.shutdown();
    untrusted.shutdown();
}

#[test]
fn live_trust_routers_restricts_ssu2_outbound_and_inbound_peers() {
    let tmp = Fixture::new();
    let mut trusted = live_ssu2_node(&tmp, "trust-ssu2-trusted", 31);
    let mut untrusted = live_ssu2_node(&tmp, "trust-ssu2-untrusted", 32);
    let trusted_id = trusted.identity();
    let untrusted_id = untrusted.identity();
    let untrusted_record = untrusted.descriptor().to_vec();
    let untrusted_ssu2 = untrusted.ssu2_listener_addr().unwrap();
    let config = RouterConfig {
        network_id: 2,
        trust_enabled: true,
        trust_hidden: true,
        trust_routers: vec![trusted_id],
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "trust-ssu2-restricted").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut a = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ssu2_listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            ssu2_advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 33)), 0)),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let a_id = a.identity();
    assert!(a.trust_restricted());
    assert!(matches!(
        a.connect_ssu2(untrusted_record, untrusted_ssu2),
        Err(ghosts_i2p::live::LiveError::Untrusted)
    ));
    let a_ssu2 = a.ssu2_listener_addr().unwrap();
    connect_pair_ssu2(&mut a, &mut trusted, trusted_id, a_id);

    // Trusted SSU2 sessions still work while hidden publication is enabled.
    a.send_data(trusted_id, MessageId::new(901), b"trusted ssu2")
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut received = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        trusted.poll_once(Duration::from_millis(2)).unwrap();
        received.extend(trusted.take_received());
        if received.iter().any(|message| message.kind == Kind::Data) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "trusted SSU2 data exchange timed out"
        );
    }
    let data = received
        .into_iter()
        .find(|message| message.kind == Kind::Data)
        .unwrap();
    assert_eq!(data.peer, a_id);
    assert_eq!(data.id, MessageId::new(901));
    assert_eq!(&data.payload[4..], b"trusted ssu2");
    let _ = a.take_received();

    // The untrusted initiator can complete its local side of the handshake,
    // but the restricted responder rejects SessionConfirmed and drops data.
    assert_eq!(
        untrusted
            .connect_ssu2(a.descriptor().to_vec(), a_ssu2)
            .unwrap(),
        a_id
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        untrusted.poll_once(Duration::from_millis(2)).unwrap();
        if untrusted.established_peers().contains(&a_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "untrusted SSU2 initiator did not finish handshake"
        );
    }
    untrusted
        .send_data(a_id, MessageId::new(902), b"untrusted ssu2")
        .unwrap();
    for _ in 0..100 {
        a.poll_once(Duration::from_millis(2)).unwrap();
        untrusted.poll_once(Duration::from_millis(2)).unwrap();
    }
    assert_eq!(a.established_peers(), vec![trusted_id]);
    assert!(!a.established_peers().contains(&untrusted_id));
    assert!(
        !a.take_received()
            .iter()
            .any(|message| message.peer == untrusted_id)
    );
    a.shutdown();
    trusted.shutdown();
    untrusted.shutdown();
}

fn connect_pair(
    a: &mut LiveNode,
    b: &mut LiveNode,
    b_id: ghosts_i2p_core::wire::RouterHash,
    a_id: ghosts_i2p_core::wire::RouterHash,
) {
    let _ = a_id;
    a.connect(b.descriptor().to_vec(), b.listener_addr())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&b_id) {
            break;
        }
        assert!(Instant::now() < deadline);
    }
}

#[test]
fn live_iterative_router_lookup_uses_search_reply_hints() {
    let tmp = Fixture::new();
    let mut a = live_node(&tmp, "lookup-a", 2);
    let mut b = live_node(&tmp, "lookup-b", 2);
    let mut c = live_node(&tmp, "lookup-c", 2);
    let d = live_node(&tmp, "lookup-d", 2);
    let a_id = a.identity();
    let b_id = b.identity();
    let c_id = c.identity();
    let d_id = d.identity();
    let d_desc = d.descriptor().to_vec();
    d.shutdown();
    connect_pair(&mut a, &mut b, b_id, a_id);
    connect_pair(&mut a, &mut c, c_id, a_id);
    // Let both handshakes finish on all sides.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&b_id)
            && a.established_peers().contains(&c_id)
            && b.established_peers().contains(&a_id)
            && c.established_peers().contains(&a_id)
        {
            break;
        }
        assert!(Instant::now() < deadline);
    }
    // B knows C (but not D), C knows D. A queries B first; B answers with a
    // DatabaseSearchReply hint pointing at C; A then learns D from C.
    b.import_router_info(c.descriptor()).unwrap();
    c.import_router_info(&d_desc).unwrap();
    let _ = a.take_received();
    let _ = b.take_received();
    let _ = c.take_received();
    a.lookup_router(d_id).unwrap();
    assert!(a.lookup_pending(d_id));
    let mut a_messages = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        a_messages.extend(a.take_received());
        if !a.lookup_pending(d_id) {
            break;
        }
        assert!(Instant::now() < deadline, "lookup did not finish");
    }
    assert_eq!(a.get_router(d_id).unwrap(), Some(d_desc));
    assert_eq!(a.take_lookup_results(), vec![(d_id, true)]);
    assert!(
        a_messages
            .iter()
            .any(|message| message.peer == b_id && message.kind == Kind::DatabaseSearchReply)
    );
    assert!(
        a_messages
            .iter()
            .any(|message| message.peer == c_id && message.kind == Kind::DatabaseStore)
    );
    a.shutdown();
    b.shutdown();
    c.shutdown();
}

#[test]
fn expired_outbound_enqueue_is_a_peer_error_not_a_daemon_error() {
    let tmp = Fixture::new();
    let mut a = live_node(&tmp, "expire-a", 2);
    let mut b = live_node(&tmp, "expire-b", 2);
    let a_id = a.identity();
    let b_id = b.identity();
    connect_pair(&mut a, &mut b, b_id, a_id);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "expiry test pair did not connect"
        );
    }
    let expires = ghosts_i2p_core::time::Timestamp::from_seconds(1).unwrap();
    let payload = database_store(0, a.descriptor(), None).unwrap();
    let message = Message::new(Kind::DatabaseStore, MessageId::new(99), expires, &payload).unwrap();
    assert!(matches!(
        a.send_i2np(b_id, &message),
        Err(ghosts_i2p::live::LiveError::NotConnected)
    ));
    // The live loop remains healthy after the dropped expired frame.
    a.poll_once(Duration::from_millis(2)).unwrap();
    b.poll_once(Duration::from_millis(2)).unwrap();
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_exploratory_reply_populates_netdb_from_discovered_router() {
    let tmp = Fixture::new();
    let floodfill_config = RouterConfig {
        network_id: 2,
        floodfill: true,
        ..test_config()
    };
    let b_router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "disc-b").unwrap(),
        &floodfill_config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut b = LiveNode::new(
        b_router,
        &floodfill_config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let mut a = live_node(&tmp, "disc-a", 2);
    let d = live_node(&tmp, "disc-d", 2);
    let a_id = a.identity();
    let b_id = b.identity();
    let d_id = d.identity();
    let d_desc = d.descriptor().to_vec();
    d.shutdown();
    connect_pair(&mut a, &mut b, b_id, a_id);
    b.import_router_info(&d_desc).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "discovery pair did not establish"
        );
    }
    assert!(a.get_router(d_id).unwrap().is_none());
    a.explore_router(RouterHash::from_bytes([0xcc; 32]))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        let started = a.request_discovered_routers(4).unwrap();
        if started > 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "exploratory search reply did not queue discovered routers"
        );
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.get_router(d_id).unwrap().is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "discovered RouterInfo was not stored in NetDb"
        );
    }
    assert_eq!(a.get_router(d_id).unwrap(), Some(d_desc));
    assert!(
        a.take_lookup_results().is_empty(),
        "background discovery must not emit user lookup results"
    );
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_tunneled_router_lookup_uses_inbound_reply_tunnel() {
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(
        &tmp,
        "tlookup-a",
        2,
        LiveSettings {
            tunnel_quantity: 1,
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut b = live_node_with_settings(
        &tmp,
        "tlookup-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut c = live_node_with_settings(
        &tmp,
        "tlookup-c",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 0)),
            accept_transit: true,
            ..base
        },
    );
    let d = live_node(&tmp, "tlookup-d", 2);
    let a_id = a.identity();
    let b_id = b.identity();
    let c_id = c.identity();
    let d_id = d.identity();
    let d_desc = d.descriptor().to_vec();
    d.shutdown();
    connect_pair(&mut a, &mut b, b_id, a_id);
    connect_pair(&mut b, &mut c, c_id, b_id);
    a.import_router_info(c.descriptor()).unwrap();
    c.import_router_info(&d_desc).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        if a.tunnel_active() == 1
            && a.inbound_tunnel_count() == 1
            && a.established_peers().contains(&b_id)
            && b.established_peers().contains(&a_id)
            && c.established_peers().contains(&b_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "tunneled lookup topology did not become ready"
        );
    }
    let (gateway, _) = a.inbound_lease().unwrap();
    assert_eq!(gateway, b_id);
    let _ = a.take_received();
    let _ = b.take_received();
    let _ = c.take_received();

    a.lookup_router_tunneled(d_id).unwrap();
    assert!(a.lookup_pending(d_id));
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut c_received = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        c_received.extend(c.take_received());
        if !a.lookup_pending(d_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "tunneled RouterInfo lookup did not complete"
        );
    }
    assert_eq!(a.get_router(d_id).unwrap(), Some(d_desc));
    assert_eq!(a.take_lookup_results(), vec![(d_id, true)]);
    assert!(
        !c_received
            .iter()
            .any(|message| message.kind == Kind::DatabaseLookup)
    );
    let request = c_received
        .into_iter()
        .find(|message| message.kind == Kind::Garlic)
        .expect("C did not receive encrypted tunneled lookup");
    assert_eq!(request.peer, b_id);
    let wall = SystemClock::default().wall().unwrap();
    let outer = Message::new(Kind::Garlic, request.id, request.expires, &request.payload).unwrap();
    let Payload::Garlic(body) = outer.decode(wall).unwrap() else {
        panic!("expected outer Garlic payload");
    };
    assert!(body.len() >= 48, "encrypted lookup envelope too short");
    let local = a.take_received();
    assert!(
        local
            .iter()
            .any(|message| message.kind == Kind::Garlic && message.peer == a_id),
        "A did not process encrypted lookup reply through its inbound tunnel"
    );
    a.shutdown();
    b.shutdown();
    c.shutdown();
}

#[test]
fn live_tunneled_router_lookup_respects_trust_policy() {
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut b = live_node_with_settings(
        &tmp,
        "ttrust-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut c = live_node_with_settings(
        &tmp,
        "ttrust-c",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 0)),
            accept_transit: true,
            ..base.clone()
        },
    );
    let d = live_node(&tmp, "ttrust-d", 2);
    let b_id = b.identity();
    let c_id = c.identity();
    let d_id = d.identity();
    let d_desc = d.descriptor().to_vec();
    d.shutdown();
    let config = RouterConfig {
        network_id: 2,
        trust_enabled: true,
        trust_routers: vec![b_id],
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "ttrust-a").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut a = LiveNode::new(
        router,
        &config,
        LiveSettings {
            tunnel_quantity: 1,
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            ..base
        },
        None,
    )
    .unwrap();
    let a_id = a.identity();
    connect_pair(&mut a, &mut b, b_id, a_id);
    connect_pair(&mut b, &mut c, c_id, b_id);
    a.import_router_info(c.descriptor()).unwrap();
    c.import_router_info(&d_desc).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        if a.tunnel_active() == 1
            && a.inbound_tunnel_count() == 1
            && c.established_peers().contains(&b_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "restricted tunneled lookup topology did not become ready"
        );
    }
    let (gateway, lease_tunnel) = a.inbound_lease().unwrap();
    assert_eq!(gateway, b_id);
    let _ = c.take_received();
    assert!(matches!(
        a.lookup_router_tunneled(d_id),
        Err(ghosts_i2p::live::LiveError::NotConnected)
    ));
    let wall = SystemClock::default().wall().unwrap();
    let expires =
        ghosts_i2p_core::time::Timestamp::from_millis(wall.millis().saturating_add(60_000));
    let lookup = Lookup {
        key: Hash32::from_bytes([7u8; 32]),
        from: b_id,
        kind: LookupKind::RouterInfo,
        tunnel: None,
        excluded: vec![],
        encryption: None,
    };
    let payload = lookup.encode().unwrap();
    let direct =
        Message::new(Kind::DatabaseLookup, MessageId::new(708), expires, &payload).unwrap();
    b.send_i2np(a_id, &direct).unwrap();
    for _ in 0..100 {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
    }
    assert!(
        !c.take_received()
            .iter()
            .any(|message| message.kind == Kind::DatabaseLookup)
    );
    // A trusted direct peer can still answer normally; the trust check rejects
    // only the untrusted reply gateway in the crafted tunneled query below.
    b.import_router_info(&d_desc).unwrap();
    let _ = a.take_received();
    let _ = b.take_received();
    let _ = c.take_received();
    a.lookup_router(d_id).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        if !a.lookup_pending(d_id) {
            break;
        }
        assert!(Instant::now() < deadline, "direct trusted lookup timed out");
    }
    assert_eq!(a.get_router(d_id).unwrap(), Some(d_desc));
    assert_eq!(a.take_lookup_results(), vec![(d_id, true)]);
    let _ = a.take_received();
    let _ = b.take_received();
    let _ = c.take_received();
    let crafted_lookup = Lookup {
        key: Hash32::from_bytes([8u8; 32]),
        from: c_id,
        kind: LookupKind::RouterInfo,
        tunnel: Some(ghosts_i2p_core::wire::TunnelId::new(lease_tunnel.value())),
        excluded: vec![],
        encryption: None,
    };
    let payload = crafted_lookup.encode().unwrap();
    let crafted =
        Message::new(Kind::DatabaseLookup, MessageId::new(709), expires, &payload).unwrap();
    b.send_i2np(a_id, &crafted).unwrap();
    for _ in 0..100 {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
    }
    assert!(
        !c.take_received()
            .iter()
            .any(|message| message.kind == Kind::DatabaseLookup)
    );
    a.shutdown();
    b.shutdown();
    c.shutdown();
}

fn live_node_with_settings(
    tmp: &Fixture,
    name: &str,
    network: u8,
    settings: LiveSettings,
) -> LiveNode {
    let config = RouterConfig {
        network_id: network,
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), name).unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    LiveNode::new(router, &config, settings, None).unwrap()
}

#[test]
fn sigtstp_state_suspends_and_resumes_ntcp2_connections() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let tmp = Fixture::new();
    let state = Arc::new(AtomicUsize::new(1));
    let mut a = live_node_with_settings(
        &tmp,
        "sigtstp-a",
        2,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            sigtstp_state: Some(Arc::clone(&state)),
            ..LiveSettings::default()
        },
    );
    let mut b = live_node(&tmp, "sigtstp-b", 2);
    let a_id = a.identity();
    let b_id = b.identity();
    connect_pair(&mut a, &mut b, b_id, a_id);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id) {
            break;
        }
        assert!(Instant::now() < deadline, "NTCP2 pair did not establish");
    }

    state.store(0, Ordering::SeqCst);
    a.poll_once(Duration::from_millis(2)).unwrap();
    assert!(!a.is_online());
    assert!(a.established_peers().is_empty());
    assert_eq!(a.connection_count(), 0);
    assert!(
        a.connect(b.descriptor().to_vec(), b.listener_addr())
            .is_err()
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        b.poll_once(Duration::from_millis(2)).unwrap();
        if b.established_peers().is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "peer did not close suspended side"
        );
    }

    state.store(1, Ordering::SeqCst);
    a.poll_once(Duration::from_millis(2)).unwrap();
    assert!(a.is_online());
    connect_pair(&mut a, &mut b, b_id, a_id);
    assert!(a.established_peers().contains(&b_id));
    a.shutdown();
    b.shutdown();
}

#[test]
fn sigtstp_suspend_clears_ssu2_sessions() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let tmp = Fixture::new();
    let state = Arc::new(AtomicUsize::new(1));
    let config = RouterConfig {
        network_id: 2,
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "sigtstp-ssu2-a").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut a = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ssu2_listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            ssu2_advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 31)), 0)),
            sigtstp_state: Some(Arc::clone(&state)),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let mut b = live_ssu2_node(&tmp, "sigtstp-ssu2-b", 32);
    let a_id = a.identity();
    let b_id = b.identity();
    connect_pair_ssu2(&mut a, &mut b, b_id, a_id);
    state.store(0, Ordering::SeqCst);
    a.poll_once(Duration::from_millis(2)).unwrap();
    assert!(!a.is_online());
    assert!(a.established_peers().is_empty());
    state.store(1, Ordering::SeqCst);
    a.poll_once(Duration::from_millis(2)).unwrap();
    assert!(a.is_online());
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_outbound_tunnel_build_transit_data_and_endpoint_delivery() {
    use ghosts_i2p_protocol::i2np::{Format, Message};
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(
        &tmp,
        "tunnel-a",
        2,
        LiveSettings {
            tunnel_quantity: 1,
            tunnel_hops: 1,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut b = live_node_with_settings(
        &tmp,
        "tunnel-b",
        2,
        LiveSettings {
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut c = live_node_with_settings(&tmp, "tunnel-c", 2, base);
    let a_id = a.identity();
    let b_id = b.identity();
    let c_id = c.identity();
    connect_pair(&mut a, &mut b, b_id, a_id);
    connect_pair(&mut b, &mut c, c_id, b_id);

    // Drive until all handshakes are done and A has built a 1-hop outbound tunnel
    // through B. The endpoint admission lives on B; the reply returns directly.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        if a.tunnel_active() == 1
            && b.established_peers().contains(&a_id)
            && c.established_peers().contains(&b_id)
        {
            break;
        }
        assert!(Instant::now() < deadline, "tunnel build did not finish");
    }
    assert_eq!(a.tunnel_active(), 1);
    let _ = a.take_received();
    let _ = b.take_received();
    let _ = c.take_received();

    // Send an I2NP Data message through the outbound tunnel. B decrypts the
    // endpoint layer and delivers Delivery::Router(C) over B's NTCP2 session;
    // C receives the verified message without ever talking to A.
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let mut data = Vec::new();
    data.extend_from_slice(&12u32.to_be_bytes());
    data.extend_from_slice(b"via !tunnel");
    let message = Message::new(Kind::Data, MessageId::new(99), expires, &data).unwrap();
    let cells = a.send_via_tunnel(c_id, &message).unwrap();
    assert_eq!(cells, 1);

    let mut received = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        received.extend(c.take_received());
        if received.iter().any(|message| message.kind == Kind::Data) {
            break;
        }
        assert!(Instant::now() < deadline, "tunnel delivery did not arrive");
    }
    let delivered = received
        .into_iter()
        .find(|message| message.kind == Kind::Data)
        .unwrap();
    assert_eq!(delivered.peer, b_id);
    assert_eq!(delivered.id, MessageId::new(99));
    assert_eq!(delivered.payload, data);
    // The forwarded I2NP frame itself is still valid on the transport.
    let encoded = Message::new(
        delivered.kind,
        delivered.id,
        delivered.expires,
        &delivered.payload,
    )
    .unwrap()
    .encode(Format::Transport)
    .unwrap();
    assert_eq!(
        Message::parse(Format::Transport, &encoded).unwrap().id(),
        MessageId::new(99)
    );

    a.shutdown();
    b.shutdown();
    c.shutdown();
}

#[test]
fn live_two_hop_outbound_tunnel_transits_and_delivers() {
    use ghosts_i2p_protocol::i2np::{Format, Message};
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(
        &tmp,
        "hop-a",
        2,
        LiveSettings {
            tunnel_quantity: 1,
            tunnel_hops: 2,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut b = live_node_with_settings(
        &tmp,
        "hop-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut c = live_node_with_settings(
        &tmp,
        "hop-c",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 0)),
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut d = live_node_with_settings(
        &tmp,
        "hop-d",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 10)), 0)),
            ..base
        },
    );
    let a_id = a.identity();
    let b_id = b.identity();
    let c_id = c.identity();
    let d_id = d.identity();
    connect_pair(&mut a, &mut b, b_id, a_id);
    connect_pair(&mut a, &mut c, c_id, a_id);
    connect_pair(&mut b, &mut c, c_id, b_id);
    connect_pair(&mut b, &mut d, d_id, b_id);
    connect_pair(&mut c, &mut d, d_id, c_id);

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        d.poll_once(Duration::from_millis(2)).unwrap();
        let ready = a.tunnel_active() == 1
            && a.established_peers().contains(&b_id)
            && a.established_peers().contains(&c_id)
            && b.established_peers().contains(&c_id)
            && b.established_peers().contains(&d_id)
            && c.established_peers().contains(&d_id);
        if ready {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "two-hop tunnel build did not finish"
        );
    }
    let _ = a.take_received();
    let _ = b.take_received();
    let _ = c.take_received();
    let _ = d.take_received();
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let mut data = Vec::new();
    data.extend_from_slice(&12u32.to_be_bytes());
    data.extend_from_slice(b"two! hop! ok");
    let message = Message::new(Kind::Data, MessageId::new(100), expires, &data).unwrap();
    assert_eq!(a.send_via_tunnel(d_id, &message).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        d.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(d.take_received());
        if got.iter().any(|message| message.kind == Kind::Data) {
            break;
        }
        assert!(Instant::now() < deadline, "two-hop delivery did not arrive");
    }
    let delivered = got
        .into_iter()
        .find(|message| message.kind == Kind::Data)
        .unwrap();
    assert!(delivered.peer == b_id || delivered.peer == c_id);
    assert_eq!(delivered.id, MessageId::new(100));
    assert_eq!(delivered.payload, data);
    let encoded = Message::new(
        delivered.kind,
        delivered.id,
        delivered.expires,
        &delivered.payload,
    )
    .unwrap()
    .encode(Format::Transport)
    .unwrap();
    assert_eq!(
        Message::parse(Format::Transport, &encoded).unwrap().id(),
        MessageId::new(100)
    );
    a.shutdown();
    b.shutdown();
    c.shutdown();
    d.shutdown();
}

#[test]
fn live_explicit_peers_policy_selects_shorter_inbound_tunnel() {
    use ghosts_i2p_core::{
        config::{DestinationOptions, ParseLimits},
        encoding::{Limits, base64_encode},
    };
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(
        &tmp,
        "explicit-a",
        2,
        LiveSettings {
            tunnel_quantity: 1,
            tunnel_hops: 2,
            inbound_quantity: 1,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut b = live_node_with_settings(
        &tmp,
        "explicit-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base
        },
    );
    let a_id = a.identity();
    let b_id = b.identity();
    let mut encoded = [0u8; 44];
    let written = base64_encode(
        b_id.as_bytes(),
        &mut encoded,
        Limits {
            input: 32,
            output: 44,
        },
    )
    .unwrap();
    let b_hash = std::str::from_utf8(&encoded[..written]).unwrap();
    let policy = DestinationOptions::parse(
        &format!("explicitPeers={b_hash}"),
        ParseLimits::default(),
        false,
    )
    .unwrap();
    assert_eq!(policy.require_runtime_support(), Ok(()));
    let local = a.ensure_local_destination().unwrap();
    a.set_stream_policy(local, policy);
    connect_pair(&mut a, &mut b, b_id, a_id);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.inbound_tunnel_count() == 1
            && a.tunnel_active() == 1
            && b.established_peers().contains(&a_id)
            && a.established_peers().contains(&b_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "explicit inbound/outbound tunnel did not build"
        );
    }
    let (gateway, _) = a.inbound_lease().unwrap();
    assert_eq!(gateway, b_id);
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_inbound_tunnel_build_gateway_pack_and_local_endpoint_delivery() {
    use ghosts_i2p_protocol::i2np::{Message, tunnel_gateway};
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(
        &tmp,
        "in-a",
        2,
        LiveSettings {
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut b = live_node_with_settings(
        &tmp,
        "in-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut c = live_node_with_settings(
        &tmp,
        "in-c",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 0)),
            ..base
        },
    );
    let a_id = a.identity();
    let b_id = b.identity();
    let c_id = c.identity();
    connect_pair(&mut a, &mut b, b_id, a_id);
    connect_pair(&mut b, &mut c, c_id, b_id);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        if a.inbound_tunnel_count() == 1
            && b.established_peers().contains(&a_id)
            && c.established_peers().contains(&b_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "inbound tunnel build did not finish"
        );
    }
    let (gateway, lease_tunnel) = a.inbound_lease().unwrap();
    assert_eq!(gateway, b_id);
    let _ = a.take_received();
    let _ = b.take_received();
    let _ = c.take_received();
    // C (a remote sender connected only to the gateway B) sends a TunnelGateway
    // message addressed to the advertised inbound lease tunnel ID. B packs it
    // into a tunnel cell, encrypts its gateway layer and sends TunnelData to A;
    // A decrypts the inbound layers and delivers the inner I2NP message locally.
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let mut data = Vec::new();
    data.extend_from_slice(&5u32.to_be_bytes());
    data.extend_from_slice(b"inbnd");
    let inner = Message::new(Kind::Data, MessageId::new(123), expires, &data).unwrap();
    let gateway_payload = tunnel_gateway(lease_tunnel, &inner).unwrap();
    let outer = Message::new(
        Kind::TunnelGateway,
        MessageId::new(124),
        expires,
        &gateway_payload,
    )
    .unwrap();
    c.send_i2np(b_id, &outer).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(a.take_received());
        if got.iter().any(|message| message.kind == Kind::Data) {
            break;
        }
        assert!(Instant::now() < deadline, "inbound tunnel delivery missing");
    }
    let delivered = got
        .into_iter()
        .find(|message| message.kind == Kind::Data)
        .unwrap();
    assert_eq!(delivered.id, MessageId::new(123));
    assert_eq!(delivered.payload, data);
    // Bind a local destination's standard LeaseSet to the inbound tunnel lease
    // and publish it to B through DatabaseStore.
    let destination = a.create_local_destination().unwrap();
    assert_eq!(a.local_destination_count(), 1);
    assert_eq!(a.publish_local_leaseset(destination, &[b_id]).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(5);
    let leaseset = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if let Some(raw) = b.get_leaseset(destination).unwrap() {
            break raw;
        }
        assert!(Instant::now() < deadline, "LeaseSet publication missing");
    };
    let parsed = ghosts_i2p_protocol::lease_set::LeaseSet::parse(
        ghosts_i2p_protocol::lease_set::STANDARD,
        &leaseset,
    )
    .unwrap();
    assert_eq!(
        parsed.identity().ident_hash().as_bytes(),
        destination.as_bytes()
    );
    let ghosts_i2p_protocol::lease_set::Verified::Active(active) = parsed
        .verify(SystemClock::default().wall().unwrap(), Duration::ZERO)
        .unwrap()
    else {
        panic!("expected active LeaseSet");
    };
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].gateway, gateway);
    assert_eq!(active[0].tunnel, lease_tunnel);
    // A's own store does not auto-admit its published LeaseSet.
    assert!(a.get_leaseset(destination).unwrap().is_none());
    // C asks B for the destination LeaseSet over a direct DatabaseLookup.
    c.lookup_leaseset(destination).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let fetched = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        if let Some(raw) = c.get_leaseset(destination).unwrap() {
            break raw;
        }
        assert!(Instant::now() < deadline, "LeaseSet lookup missing");
    };
    assert_eq!(fetched, leaseset);
    assert_eq!(
        c.take_lookup_results(),
        vec![(
            ghosts_i2p_core::wire::RouterHash::from_bytes(*destination.as_bytes()),
            true
        )]
    );
    a.shutdown();
    b.shutdown();
    c.shutdown();
}

#[test]
fn live_router_info_publication_gets_delivery_status_ack() {
    let tmp = Fixture::new();
    let mut a = live_node(&tmp, "pub-a", 2);
    let mut b = live_node(&tmp, "pub-b", 2);
    let a_id = a.identity();
    let b_id = b.identity();
    connect_pair(&mut a, &mut b, b_id, a_id);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id) {
            break;
        }
        assert!(Instant::now() < deadline);
    }
    let _ = a.take_received();
    let _ = b.take_received();
    let token = a.publish_router_info_tracked(b_id).unwrap();
    assert_ne!(token.value(), 0);
    assert!(a.publication_pending());
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut results = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        results.extend(a.take_publish_results());
        if !results.is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "DeliveryStatus ack missing");
    }
    assert_eq!(results, vec![(b_id, true)]);
    assert!(!a.publication_pending());
    assert_eq!(b.get_router(a_id).unwrap(), Some(a.descriptor().to_vec()));
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_nat_pmp_maps_listener_and_cleans_up_on_shutdown() {
    use ghosts_i2p::nat::{NatError, PortProtocol, natpmp::NatPmpTransport};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;
    use std::rc::Rc;
    struct Shared {
        responses: VecDeque<Vec<u8>>,
        calls: Vec<(Ipv4Addr, Vec<u8>)>,
    }
    struct FakePmp(Rc<RefCell<Shared>>);
    impl NatPmpTransport for FakePmp {
        fn exchange(&mut self, gateway: Ipv4Addr, request: &[u8]) -> Result<Vec<u8>, NatError> {
            let mut shared = self.0.borrow_mut();
            shared.calls.push((gateway, request.to_vec()));
            shared.responses.pop_front().ok_or(NatError::Transport)
        }
    }
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: None,
        ssu2_listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        ssu2_mtu4: Some(1400),
        ..LiveSettings::default()
    };
    let mut node = live_node_with_settings(&tmp, "natpmp", 2, base);
    let port = node.listener_addr().port();
    let ssu2_port = node.ssu2_listener_addr().unwrap().port();
    let initial = ghosts_i2p_protocol::router_info::RouterInfo::parse(node.descriptor()).unwrap();
    // NAT-mode routers retain unpublished NTCP2/SSU2 transport stubs so they
    // can still authenticate outbound handshakes without claiming reachability.
    assert_eq!(initial.addresses().len(), 2);
    assert_eq!(initial.options().get("caps").copied(), Some("LU"));
    let initial_ntcp = initial
        .addresses()
        .iter()
        .find(|address| address.transport == ghosts_i2p_protocol::router_info::Transport::Ntcp2)
        .unwrap();
    assert!(!initial_ntcp.options.contains_key("host"));
    assert!(!initial_ntcp.options.contains_key("port"));
    assert!(!initial_ntcp.options.contains_key("i"));
    assert_eq!(initial_ntcp.options.get("caps").copied(), Some("4"));
    let initial_ssu2 = initial
        .addresses()
        .iter()
        .find(|address| address.transport == ghosts_i2p_protocol::router_info::Transport::Ssu2)
        .unwrap();
    assert!(!initial_ssu2.options.contains_key("host"));
    assert!(!initial_ssu2.options.contains_key("port"));
    assert!(initial_ssu2.options.contains_key("i"));
    assert_eq!(initial_ssu2.options.get("caps").copied(), Some("4"));
    let pmp_map = |opcode: u8, internal_port: u16, lifetime: u32| {
        let mut v = vec![0, opcode, 0, 0];
        v.extend_from_slice(&1u32.to_be_bytes());
        v.extend_from_slice(&internal_port.to_be_bytes());
        v.extend_from_slice(&internal_port.to_be_bytes());
        v.extend_from_slice(&lifetime.to_be_bytes());
        v
    };
    let shared = Rc::new(RefCell::new(Shared {
        responses: VecDeque::from([
            {
                let mut v = vec![0, 128, 0, 0];
                v.extend_from_slice(&1u32.to_be_bytes());
                v.extend_from_slice(&[8, 8, 8, 8]);
                v
            },
            pmp_map(130, port, 60),
            pmp_map(129, ssu2_port, 60),
            pmp_map(130, port, 0),
            pmp_map(129, ssu2_port, 0),
        ]),
        calls: Vec::new(),
    }));
    let gateway = Ipv4Addr::new(192, 168, 1, 1);
    node.enable_nat_pmp(gateway, 60, Box::new(FakePmp(shared.clone())))
        .unwrap();
    {
        let shared = shared.borrow();
        assert_eq!(shared.calls.len(), 3);
        assert_eq!(shared.calls[0].1, vec![0, 0]);
        assert_eq!(shared.calls[1].1[1], PortProtocol::Tcp.natpmp_opcode());
        assert_eq!(&shared.calls[1].1[4..6], &port.to_be_bytes());
        assert_eq!(shared.calls[2].1[1], PortProtocol::Udp.natpmp_opcode());
        assert_eq!(&shared.calls[2].1[4..6], &ssu2_port.to_be_bytes());
    }
    let (published_at, ntcp_iv, ssu2_intro) = {
        let published =
            ghosts_i2p_protocol::router_info::RouterInfo::parse(node.descriptor()).unwrap();
        assert_eq!(published.options().get("caps").copied(), Some("LR"));
        assert_eq!(published.addresses().len(), 2);
        let ntcp = published
            .addresses()
            .iter()
            .find(|address| address.transport == ghosts_i2p_protocol::router_info::Transport::Ntcp2)
            .unwrap();
        assert_eq!(ntcp.options.get("host").copied(), Some("8.8.8.8"));
        let port_text = port.to_string();
        assert_eq!(ntcp.options.get("port").copied(), Some(port_text.as_str()));
        let ssu2 = published
            .addresses()
            .iter()
            .find(|address| address.transport == ghosts_i2p_protocol::router_info::Transport::Ssu2)
            .unwrap();
        assert_eq!(ssu2.options.get("host").copied(), Some("8.8.8.8"));
        let ssu2_port_text = ssu2_port.to_string();
        assert_eq!(
            ssu2.options.get("port").copied(),
            Some(ssu2_port_text.as_str())
        );
        assert_eq!(ssu2.options.get("caps").copied(), Some("BC"));
        assert_eq!(ssu2.options.get("mtu").copied(), Some("1400"));
        (
            published.published(),
            ntcp.options.get("i").copied().unwrap().to_owned(),
            ssu2.options.get("i").copied().unwrap().to_owned(),
        )
    };
    assert!(
        !node
            .apply_nat_external_ip(Ipv4Addr::new(192, 168, 1, 20))
            .unwrap()
    );
    assert!(
        !node
            .apply_nat_external_ip(Ipv4Addr::new(8, 8, 8, 8))
            .unwrap()
    );
    assert!(
        node.apply_nat_external_ip(Ipv4Addr::new(9, 9, 9, 9))
            .unwrap()
    );
    let updated = ghosts_i2p_protocol::router_info::RouterInfo::parse(node.descriptor()).unwrap();
    assert_eq!(updated.addresses().len(), 2);
    for address in updated.addresses() {
        assert_eq!(address.options.get("host").copied(), Some("9.9.9.9"));
    }
    let ntcp = updated
        .addresses()
        .iter()
        .find(|address| address.transport == ghosts_i2p_protocol::router_info::Transport::Ntcp2)
        .unwrap();
    let ssu2 = updated
        .addresses()
        .iter()
        .find(|address| address.transport == ghosts_i2p_protocol::router_info::Transport::Ssu2)
        .unwrap();
    assert_eq!(ntcp.options.get("i").copied(), Some(ntcp_iv.as_str()));
    assert_eq!(ssu2.options.get("i").copied(), Some(ssu2_intro.as_str()));
    assert!(updated.published() > published_at);
    drop(updated);
    node.shutdown();
    let shared = shared.borrow();
    assert_eq!(shared.calls.len(), 5);
    assert_eq!(shared.calls[3].1[1], PortProtocol::Tcp.natpmp_opcode());
    assert_eq!(&shared.calls[3].1[8..12], &0u32.to_be_bytes());
    assert_eq!(shared.calls[4].1[1], PortProtocol::Udp.natpmp_opcode());
    assert_eq!(&shared.calls[4].1[8..12], &0u32.to_be_bytes());
}

#[test]
fn live_upnp_probes_maps_listener_and_cleans_up_on_shutdown() {
    use ghosts_i2p::nat::NatError;
    use ghosts_i2p::nat::upnp::{HttpReply, UpnpLocation, UpnpTransport};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::net::Ipv4Addr;
    use std::rc::Rc;
    struct Shared {
        posts: VecDeque<HttpReply>,
        actions: Vec<String>,
    }
    struct FakeUpnp(Rc<RefCell<Shared>>);
    impl UpnpTransport for FakeUpnp {
        fn get(&mut self, _url: &UpnpLocation, _max: usize) -> Result<HttpReply, NatError> {
            Ok(HttpReply {
                status: 200,
                body: b"<root><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></root>".to_vec(),
            })
        }
        fn post(
            &mut self,
            _url: &UpnpLocation,
            action: &str,
            _body: &[u8],
            _max: usize,
        ) -> Result<HttpReply, NatError> {
            let mut shared = self.0.borrow_mut();
            shared.actions.push(action.to_owned());
            shared.posts.pop_front().ok_or(NatError::Transport)
        }
    }
    fn ok(body: Vec<u8>) -> HttpReply {
        HttpReply { status: 200, body }
    }
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut node = live_node_with_settings(&tmp, "upnp", 2, base);
    let port = node.listener_addr().port();
    let external = b"<s:Envelope><s:Body><u:GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.9</NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>".to_vec();
    let shared = Rc::new(RefCell::new(Shared {
        posts: VecDeque::from([ok(external), ok(Vec::new()), ok(Vec::new())]),
        actions: Vec::new(),
    }));
    let source = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    let ssdp = b"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:2\r\nUSN: uuid:x\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
    node.enable_upnp(
        source,
        ssdp,
        Box::new(FakeUpnp(shared.clone())),
        Ipv4Addr::new(192, 168, 1, 20),
        60,
        "ghosts-i2p",
    )
    .unwrap();
    {
        let shared = shared.borrow();
        assert_eq!(shared.actions.len(), 2);
        assert!(shared.actions[0].ends_with("#GetExternalIPAddress"));
        assert!(shared.actions[1].ends_with("#AddPortMapping"));
    }
    {
        let explicit =
            ghosts_i2p_protocol::router_info::RouterInfo::parse(node.descriptor()).unwrap();
        assert_eq!(explicit.addresses().len(), 1);
        assert_eq!(
            explicit.addresses()[0].options.get("host").copied(),
            Some("8.8.8.8")
        );
        let port_text = port.to_string();
        assert_eq!(
            explicit.addresses()[0].options.get("port").copied(),
            Some(port_text.as_str())
        );
    }
    assert!(
        !node
            .apply_nat_external_ip(Ipv4Addr::new(9, 9, 9, 9))
            .unwrap()
    );
    node.shutdown();
    let shared = shared.borrow();
    assert_eq!(shared.actions.len(), 3);
    assert!(shared.actions[2].ends_with("#DeletePortMapping"));
}

#[test]
fn config_bandwidth_and_share_apply_to_live_policy() {
    use ghosts_i2p_core::config::Bandwidth;
    let tmp = Fixture::new();
    let config = RouterConfig {
        network_id: 2,
        bandwidth: Bandwidth::Limited(8),
        share: 0,
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "cfg").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let settings = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        accept_transit: true,
        ..LiveSettings::default()
    };
    // Share=0 disables transit acceptance even if the caller requested it.
    let node = LiveNode::new(router, &config, settings, None).unwrap();
    // Verify transport policy through a direct engine instance in parallel.
    let router2 = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "cfg2").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mono = ghosts_i2p_core::time::SystemClock::default()
        .monotonic()
        .unwrap();
    let engine = ghosts_i2p::engine::RouterEngine::new(router2, &config, mono).unwrap();
    assert_eq!(engine.policy().global_bytes_per_second, 8 * 1024);
    assert_eq!(engine.policy().peer_bytes_per_second, 1024);
    assert_eq!(engine.policy().burst, 4096);
    // A transit route request would be rejected when sharing is disabled; the
    // node still starts and serves control/transport.
    node.shutdown();
}

#[test]
fn live_ssu2_udp_handshake_and_i2np_exchange() {
    use ghosts_i2p::ssu2_live::{Ssu2Node, Ssu2Settings};
    let tmp = Fixture::new();
    let make = |name: &str, token: [u8; 8]| {
        let config = RouterConfig {
            network_id: 2,
            ..test_config()
        };
        let router = ghosts_i2p::router::Router::initialize(
            DataDir::create(tmp.path(), name).unwrap(),
            &config,
            SystemClock::default().wall().unwrap(),
        )
        .unwrap();
        Ssu2Node::new(
            router,
            &config,
            Ssu2Settings {
                listen: SocketAddr::from(([127, 0, 0, 1], 0)),
                advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
                token,
                ..Ssu2Settings::default()
            },
        )
        .unwrap()
    };
    let mut a = make("ssu2-a", [0x11; 8]);
    let mut b = make("ssu2-b", [0x22; 8]);
    let a_id = a.identity();
    let b_id = b.identity();
    assert_ne!(a.listener_addr(), b.listener_addr());
    assert_eq!(
        a.connect(b.descriptor().to_vec(), b.listener_addr())
            .unwrap(),
        b_id
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(5)).unwrap();
        b.poll_once(Duration::from_millis(5)).unwrap();
        if a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id) {
            break;
        }
        assert!(Instant::now() < deadline, "SSU2 handshake timed out");
    }
    a.send_data(b_id, MessageId::new(77), b"ssu2 live").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(5)).unwrap();
        b.poll_once(Duration::from_millis(5)).unwrap();
        got.extend(b.take_received());
        if got.iter().any(|m| m.kind == Kind::Data) {
            break;
        }
        assert!(Instant::now() < deadline, "SSU2 data timed out");
    }
    let message = got.into_iter().find(|m| m.kind == Kind::Data).unwrap();
    assert_eq!(message.peer, a_id);
    assert_eq!(message.id, MessageId::new(77));
    assert_eq!(&message.payload[..4], &9u32.to_be_bytes());
    assert_eq!(&message.payload[4..], b"ssu2 live");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(5)).unwrap();
        b.poll_once(Duration::from_millis(5)).unwrap();
        if a.outstanding_packets(&b_id) == Some(0) {
            break;
        }
        assert!(Instant::now() < deadline, "SSU2 ACK window did not clear");
    }
    b.send_data(a_id, MessageId::new(78), b"reply ssu2")
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(5)).unwrap();
        b.poll_once(Duration::from_millis(5)).unwrap();
        got.extend(a.take_received());
        if got.iter().any(|m| m.kind == Kind::Data) && b.outstanding_packets(&a_id) == Some(0) {
            break;
        }
        assert!(Instant::now() < deadline, "SSU2 reply/ACK timed out");
    }
    let reply = got.into_iter().find(|m| m.kind == Kind::Data).unwrap();
    assert_eq!(reply.peer, b_id);
    assert_eq!(reply.id, MessageId::new(78));
    assert_eq!(&reply.payload[4..], b"reply ssu2");
    a.request_relay_tag(&b_id).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let tag = loop {
        a.poll_once(Duration::from_millis(5)).unwrap();
        b.poll_once(Duration::from_millis(5)).unwrap();
        if let Some(tag) = a.relay_tag(&b_id) {
            break tag;
        }
        assert!(Instant::now() < deadline, "SSU2 relay tag timed out");
    };
    assert_ne!(tag, 0);
    assert_eq!(b.relay_reservations(), 1);
    assert!(b.token_count() >= 1);
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_outbound_tunnel_delivers_to_remote_inbound_lease_tunnel() {
    use ghosts_i2p_protocol::i2np::Message;
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(
        &tmp,
        "lease-a",
        2,
        LiveSettings {
            tunnel_quantity: 1,
            tunnel_hops: 1,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut b = live_node_with_settings(
        &tmp,
        "lease-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut c = live_node_with_settings(
        &tmp,
        "lease-c",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 0)),
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            ..base
        },
    );
    let a_id = a.identity();
    let b_id = b.identity();
    let c_id = c.identity();
    connect_pair(&mut a, &mut b, b_id, a_id);
    connect_pair(&mut b, &mut c, c_id, b_id);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        if a.tunnel_active() == 1
            && c.inbound_tunnel_count() == 1
            && b.established_peers().contains(&a_id)
            && b.established_peers().contains(&c_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "cross tunnel build did not finish"
        );
    }
    let (gateway, lease_tunnel) = c.inbound_lease().unwrap();
    assert_eq!(gateway, b_id);
    let _ = a.take_received();
    let _ = b.take_received();
    let _ = c.take_received();
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let mut data = Vec::new();
    data.extend_from_slice(&9u32.to_be_bytes());
    data.extend_from_slice(b"lease!msg");
    let inner = Message::new(Kind::Data, MessageId::new(201), expires, &data).unwrap();
    assert_eq!(a.send_to_lease(gateway, lease_tunnel, &inner).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(c.take_received());
        if got.iter().any(|message| message.kind == Kind::Data) {
            break;
        }
        assert!(Instant::now() < deadline, "cross tunnel delivery missing");
    }
    let delivered = got.into_iter().find(|m| m.kind == Kind::Data).unwrap();
    assert_eq!(delivered.peer, c_id);
    assert_eq!(delivered.id, MessageId::new(201));
    assert_eq!(delivered.payload, data);
    a.shutdown();
    b.shutdown();
    c.shutdown();
}

#[test]
fn live_garlic_ratchet_handshake_and_encrypted_destination_delivery() {
    use ghosts_i2p_protocol::i2np::Message;
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(
        &tmp,
        "dest-a",
        2,
        LiveSettings {
            tunnel_quantity: 1,
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut b = live_node_with_settings(
        &tmp,
        "dest-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            tunnel_quantity: 1,
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut x = live_node_with_settings(
        &tmp,
        "dest-x",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 0)),
            accept_transit: true,
            ..base
        },
    );
    let a_id = a.identity();
    let b_id = b.identity();
    let x_id = x.identity();
    connect_pair(&mut a, &mut x, x_id, a_id);
    connect_pair(&mut b, &mut x, x_id, b_id);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if a.tunnel_active() == 1
            && b.tunnel_active() == 1
            && a.inbound_tunnel_count() == 1
            && b.inbound_tunnel_count() == 1
            && x.established_peers().contains(&a_id)
            && x.established_peers().contains(&b_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "destination tunnels did not build"
        );
    }
    let da = a.create_local_destination().unwrap();
    let db = b.create_local_destination().unwrap();
    // Publish A's LeaseSet via X, then let B fetch it.
    assert_eq!(a.publish_local_leaseset(da, &[x_id]).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.get_leaseset(da).unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "A LeaseSet not stored at X");
    }
    b.lookup_leaseset(da).unwrap();
    loop {
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if b.get_leaseset(da).unwrap().is_some()
            && !b.lookup_pending(ghosts_i2p_core::wire::RouterHash::from_bytes(
                *da.as_bytes(),
            ))
        {
            break;
        }
        assert!(Instant::now() < deadline, "B could not fetch A LeaseSet");
    }
    // Publish B's LeaseSet via X, then let A fetch it.
    assert_eq!(b.publish_local_leaseset(db, &[x_id]).unwrap(), 1);
    loop {
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.get_leaseset(db).unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "B LeaseSet not stored at X");
    }
    a.lookup_leaseset(db).unwrap();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if a.get_leaseset(db).unwrap().is_some()
            && !a.lookup_pending(ghosts_i2p_core::wire::RouterHash::from_bytes(
                *db.as_bytes(),
            ))
        {
            break;
        }
        assert!(Instant::now() < deadline, "A could not fetch B LeaseSet");
    }
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let mut body = Vec::new();
    body.extend_from_slice(&5u32.to_be_bytes());
    body.extend_from_slice(b"first");
    let first = Message::new(Kind::Data, MessageId::new(301), expires, &body).unwrap();
    a.start_destination_message(da, db, &first).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut b_events = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        b_events.extend(b.take_destination_received());
        if a.destination_session_ready(da, db)
            && b_events.iter().any(|e| e.id == MessageId::new(301))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "ratchet handshake/delivery failed"
        );
    }
    let initial = b_events
        .iter()
        .find(|e| e.id == MessageId::new(301))
        .unwrap();
    assert_eq!(initial.destination, db);
    assert_eq!(initial.remote, da);
    assert_eq!(initial.payload, body);
    // Subsequent message uses the established encrypted Existing session.
    let mut body2 = Vec::new();
    body2.extend_from_slice(&6u32.to_be_bytes());
    body2.extend_from_slice(b"secret");
    let second = Message::new(Kind::Data, MessageId::new(302), expires, &body2).unwrap();
    a.send_destination_message(da, db, &second).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(b.take_destination_received());
        if got.iter().any(|e| e.id == MessageId::new(302)) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "encrypted destination message missing"
        );
    }
    let delivered = got
        .into_iter()
        .find(|e| e.id == MessageId::new(302))
        .unwrap();
    assert_eq!(delivered.remote, da);
    assert_eq!(delivered.payload, body2);
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_streaming_over_encrypted_destination_session() {
    use ghosts_i2p_destination::streaming::State as StreamState;
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(
        &tmp,
        "stream-a",
        2,
        LiveSettings {
            tunnel_quantity: 1,
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut b = live_node_with_settings(
        &tmp,
        "stream-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            tunnel_quantity: 1,
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut x = live_node_with_settings(
        &tmp,
        "stream-x",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 0)),
            accept_transit: true,
            ..base
        },
    );
    let a_id = a.identity();
    let b_id = b.identity();
    let x_id = x.identity();
    connect_pair(&mut a, &mut x, x_id, a_id);
    connect_pair(&mut b, &mut x, x_id, b_id);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if a.tunnel_active() == 1
            && b.tunnel_active() == 1
            && a.inbound_tunnel_count() == 1
            && b.inbound_tunnel_count() == 1
        {
            break;
        }
        assert!(Instant::now() < deadline, "tunnels did not build");
    }
    let da = a.create_local_destination().unwrap();
    let db = b.create_local_destination().unwrap();
    assert_eq!(a.publish_local_leaseset(da, &[x_id]).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.get_leaseset(da).unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "A LeaseSet not stored");
    }
    b.lookup_leaseset(da).unwrap();
    loop {
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if b.get_leaseset(da).unwrap().is_some()
            && !b.lookup_pending(ghosts_i2p_core::wire::RouterHash::from_bytes(
                *da.as_bytes(),
            ))
        {
            break;
        }
        assert!(Instant::now() < deadline, "B could not fetch A LeaseSet");
    }
    assert_eq!(b.publish_local_leaseset(db, &[x_id]).unwrap(), 1);
    loop {
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.get_leaseset(db).unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "B LeaseSet not stored");
    }
    a.lookup_leaseset(db).unwrap();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if a.get_leaseset(db).unwrap().is_some()
            && !a.lookup_pending(ghosts_i2p_core::wire::RouterHash::from_bytes(
                *db.as_bytes(),
            ))
        {
            break;
        }
        assert!(Instant::now() < deadline, "A could not fetch B LeaseSet");
    }
    // stream_connect carries the streaming SYN as the initial ratchet clove,
    // and the NSR reply carries the SYN-ACK.
    let conn_a = a.stream_connect(da, db).unwrap();
    let mut conn_b = None;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if conn_b.is_none() {
            conn_b = b.take_stream_accepted().into_iter().next();
        }
        if let Some(cb) = conn_b
            && a.stream_state(conn_a) == Some(StreamState::Established)
            && b.stream_state(cb) == Some(StreamState::Established)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "streaming handshake did not finish"
        );
    }
    let conn_b = conn_b.unwrap();
    assert_eq!(a.stream_peer(conn_a), Some((da, db)));
    assert_eq!(b.stream_peer(conn_b), Some((db, da)));
    // A -> B streaming data, split across multiple MTU packets.
    let payload_a: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(a.stream_write(conn_a, &payload_a).unwrap(), payload_a.len());
    let mut got_b = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        got_b.extend(b.stream_read(conn_b).unwrap());
        if got_b.len() == payload_a.len() {
            break;
        }
        assert!(Instant::now() < deadline, "stream A->B data missing");
    }
    assert_eq!(got_b, payload_a);
    // B -> A streaming data on the same established connection.
    let payload_b = b"echo over encrypted destination";
    assert_eq!(b.stream_write(conn_b, payload_b).unwrap(), payload_b.len());
    let mut got_a = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        got_a.extend(a.stream_read(conn_a).unwrap());
        if got_a.len() == payload_b.len() {
            break;
        }
        assert!(Instant::now() < deadline, "stream B->A data missing");
    }
    assert_eq!(got_a, payload_b);
    // Clean close propagation.
    a.stream_close(conn_a).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if b.stream_state(conn_b) == Some(StreamState::Closed) {
            break;
        }
        assert!(Instant::now() < deadline, "stream close not received");
    }
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

fn setup_destination_pair(prefix: &str) -> (Fixture, LiveNode, LiveNode, LiveNode, Hash32, Hash32) {
    setup_destination_pair_with(prefix, |_| {})
}

fn setup_destination_pair_with(
    prefix: &str,
    customize: impl Fn(&mut LiveSettings),
) -> (Fixture, LiveNode, LiveNode, LiveNode, Hash32, Hash32) {
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a_settings = LiveSettings {
        tunnel_quantity: 1,
        tunnel_hops: 1,
        inbound_quantity: 1,
        accept_transit: true,
        ..base.clone()
    };
    customize(&mut a_settings);
    let mut a = live_node_with_settings(&tmp, &format!("{prefix}-a"), 2, a_settings);
    let mut b_settings = LiveSettings {
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
        tunnel_quantity: 1,
        tunnel_hops: 1,
        inbound_quantity: 1,
        accept_transit: true,
        ..base.clone()
    };
    customize(&mut b_settings);
    let mut b = live_node_with_settings(&tmp, &format!("{prefix}-b"), 2, b_settings);
    let mut x_settings = LiveSettings {
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 0)),
        accept_transit: true,
        ..base
    };
    customize(&mut x_settings);
    let mut x = live_node_with_settings(&tmp, &format!("{prefix}-x"), 2, x_settings);
    let a_id = a.identity();
    let b_id = b.identity();
    let x_id = x.identity();
    connect_pair(&mut a, &mut x, x_id, a_id);
    connect_pair(&mut b, &mut x, x_id, b_id);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if a.tunnel_active() == 1
            && b.tunnel_active() == 1
            && a.inbound_tunnel_count() == 1
            && b.inbound_tunnel_count() == 1
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "destination tunnels did not build"
        );
    }
    let da = a.create_local_destination().unwrap();
    let db = b.create_local_destination().unwrap();
    assert_eq!(a.publish_local_leaseset(da, &[x_id]).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.get_leaseset(da).unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "A LeaseSet not stored");
    }
    b.lookup_leaseset(da).unwrap();
    loop {
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if b.get_leaseset(da).unwrap().is_some()
            && !b.lookup_pending(ghosts_i2p_core::wire::RouterHash::from_bytes(
                *da.as_bytes(),
            ))
        {
            break;
        }
        assert!(Instant::now() < deadline, "B could not fetch A LeaseSet");
    }
    assert_eq!(b.publish_local_leaseset(db, &[x_id]).unwrap(), 1);
    loop {
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.get_leaseset(db).unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "B LeaseSet not stored");
    }
    a.lookup_leaseset(db).unwrap();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if a.get_leaseset(db).unwrap().is_some()
            && !a.lookup_pending(ghosts_i2p_core::wire::RouterHash::from_bytes(
                *db.as_bytes(),
            ))
        {
            break;
        }
        assert!(Instant::now() < deadline, "A could not fetch B LeaseSet");
    }
    (tmp, a, b, x, da, db)
}

fn b32_name(hash: Hash32) -> String {
    use ghosts_i2p_core::{
        encoding::{Limits, format_destination},
        wire::DestinationHash,
    };
    let mut out = [0u8; 60];
    format_destination(
        &DestinationHash::from_bytes(*hash.as_bytes()),
        &mut out,
        Limits {
            input: 32,
            output: 60,
        },
    )
    .unwrap();
    String::from_utf8(out.to_vec()).unwrap()
}

#[test]
fn live_ratchet_inbound_tags_policy_opens_and_delivers_destination_session() {
    use ghosts_i2p_core::config::{DestinationOptions, ParseLimits};
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("ratchet-tags");
    let options = DestinationOptions::parse(
        "crypto.ratchet.inboundTags=48",
        ParseLimits::default(),
        false,
    )
    .unwrap();
    assert_eq!(options.require_runtime_support(), Ok(()));
    a.set_stream_policy(da, options.clone());
    b.set_stream_policy(db, options);
    let wall = SystemClock::default().wall().unwrap();
    let expires =
        ghosts_i2p_core::time::Timestamp::from_millis(wall.millis().saturating_add(60_000));
    let mut body = Vec::new();
    body.extend_from_slice(&9u32.to_be_bytes());
    body.extend_from_slice(b"tagwindow");
    let first = Message::new(Kind::Data, MessageId::new(1401), expires, &body).unwrap();
    a.start_destination_message(da, db, &first).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut b_events = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        b_events.extend(b.take_destination_received());
        if a.destination_session_ready(da, db)
            && b_events
                .iter()
                .any(|event| event.id == MessageId::new(1401))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "configured ratchet tag window handshake failed"
        );
    }
    let initial = b_events
        .iter()
        .find(|event| event.id == MessageId::new(1401))
        .unwrap();
    assert_eq!(initial.payload, body);
    let mut body2 = Vec::new();
    body2.extend_from_slice(&11u32.to_be_bytes());
    body2.extend_from_slice(b"tag-window2");
    let second = Message::new(Kind::Data, MessageId::new(1402), expires, &body2).unwrap();
    a.send_destination_message(da, db, &second).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(b.take_destination_received());
        if got.iter().any(|event| event.id == MessageId::new(1402)) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "configured window data timed out"
        );
    }
    assert_eq!(
        got.into_iter()
            .find(|event| event.id == MessageId::new(1402))
            .unwrap()
            .payload,
        body2
    );
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_destination_rejects_malformed_data_envelopes() {
    use ghosts_i2p_destination::datagram::{PROTOCOL_RAW, encode_data_message};
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("envelope");
    let wall = SystemClock::default().wall().unwrap();
    let expires =
        ghosts_i2p_core::time::Timestamp::from_millis(wall.millis().saturating_add(60_000));
    let mut malformed = encode_data_message(0, 0, PROTOCOL_RAW, b"x").unwrap();
    malformed.pop();
    let first = Message::new(Kind::Data, MessageId::new(1201), expires, &malformed).unwrap();
    a.start_destination_message(da, db, &first).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !a.destination_session_ready(da, db) {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        assert!(
            Instant::now() < deadline,
            "destination session did not open"
        );
    }
    let mut unknown_protocol = encode_data_message(0, 0, PROTOCOL_RAW, b"x").unwrap();
    unknown_protocol[4 + 9] = 99;
    let second =
        Message::new(Kind::Data, MessageId::new(1202), expires, &unknown_protocol).unwrap();
    a.send_destination_message(da, db, &second).unwrap();
    let mut received = Vec::new();
    for _ in 0..100 {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        received.extend(b.take_destination_received());
    }
    assert!(
        received.is_empty(),
        "malformed or unknown-protocol data envelope was delivered"
    );
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_socks5_proxy_relays_bytes_over_destination_stream() {
    use std::{
        io::{Read, Write},
        net::TcpStream as StdTcpStream,
        sync::mpsc,
        thread,
    };
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("socks");
    let socks_addr = a
        .enable_socks_proxy(SocketAddr::from(([127, 0, 0, 1], 0)), da)
        .unwrap();
    let host = b32_name(db);
    let (tx, rx) = mpsc::channel();
    let client_host = host.clone();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let mut s = StdTcpStream::connect(socks_addr).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(15))).unwrap();
            s.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
            let mut selected = [0u8; 2];
            s.read_exact(&mut selected).map_err(|e| e.to_string())?;
            if selected != [5, 0] {
                return Err(format!("bad method selection {selected:?}"));
            }
            let mut request = vec![5, 1, 0, 3, client_host.len() as u8];
            request.extend_from_slice(client_host.as_bytes());
            request.extend_from_slice(&80u16.to_be_bytes());
            s.write_all(&request).map_err(|e| e.to_string())?;
            let mut reply = [0u8; 10];
            s.read_exact(&mut reply).map_err(|e| e.to_string())?;
            if reply[0] != 5 || reply[1] != 0 {
                return Err(format!("SOCKS5 connect failed {reply:?}"));
            }
            s.write_all(b"ping over socks").map_err(|e| e.to_string())?;
            let mut echoed = [0u8; 15];
            s.read_exact(&mut echoed).map_err(|e| e.to_string())?;
            Ok(echoed.to_vec())
        })();
        let _ = tx.send(result);
    });
    let mut accepted = None;
    let deadline = Instant::now() + Duration::from_secs(20);
    let answer = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if accepted.is_none() {
            accepted = b.take_stream_accepted().into_iter().next();
        }
        if let Some(conn) = accepted {
            let data = b.stream_read(conn).unwrap();
            if !data.is_empty() {
                b.stream_write(conn, &data).unwrap();
            }
        }
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(Instant::now() < deadline, "SOCKS5 relay did not complete");
    };
    assert_eq!(answer.unwrap(), b"ping over socks");
    let _ = &host;
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn reservedrange_false_allows_loopback_auto_dial_and_sigtstp_reconnect() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let tmp = Fixture::new();
    let config = RouterConfig {
        reservedrange: false,
        ..test_config()
    };
    let make = |name: &str, state: Option<Arc<AtomicUsize>>, auto_dial: usize| -> LiveNode {
        let router = ghosts_i2p::router::Router::initialize(
            DataDir::create(tmp.path(), name).unwrap(),
            &config,
            SystemClock::default().wall().unwrap(),
        )
        .unwrap();
        LiveNode::new(
            router,
            &config,
            LiveSettings {
                listen: SocketAddr::from(([127, 0, 0, 1], 0)),
                advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)),
                auto_dial,
                sigtstp_state: state,
                ..LiveSettings::default()
            },
            None,
        )
        .unwrap()
    };
    let state = Arc::new(AtomicUsize::new(1));
    let mut a = make("local-range-a", Some(Arc::clone(&state)), 1);
    let mut b = make("local-range-b", None, 0);
    let a_id = a.identity();
    let b_id = b.identity();
    a.import_router_info(b.descriptor()).unwrap();
    assert_eq!(a.connect_known_peers(1).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "loopback auto-dial did not establish"
        );
    }

    state.store(0, Ordering::SeqCst);
    a.poll_once(Duration::from_millis(2)).unwrap();
    assert!(!a.is_online());
    assert!(a.established_peers().is_empty());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        b.poll_once(Duration::from_millis(2)).unwrap();
        if b.established_peers().is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "loopback peer did not close");
    }

    state.store(1, Ordering::SeqCst);
    a.poll_once(Duration::from_millis(2)).unwrap();
    assert!(a.is_online());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "loopback auto-dial did not reconnect after SIGCONT"
        );
    }
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_destination_policy_honors_dont_publish_and_gates_unrouted_options() {
    use ghosts_i2p_core::config::{DestinationOptions, ParseLimits, parse_tunnels};
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "dest-policy", 2);
    let destination = node.ensure_local_destination().unwrap();
    let local = DestinationOptions::parse(
        "i2cp.dontPublishLeaseSet=true",
        ParseLimits::default(),
        false,
    )
    .unwrap();
    assert_eq!(local.require_runtime_support(), Ok(()));
    node.set_stream_policy(destination, local);
    let body = node.build_local_leaseset(destination).unwrap();
    let set = ghosts_i2p_protocol::lease_set::LeaseSet::parse(
        ghosts_i2p_protocol::lease_set::STANDARD,
        &body,
    )
    .unwrap();
    assert_eq!(set.flags(), Some(2));
    assert!(node.publish_local_leaseset(destination, &[]).is_err());

    let public = DestinationOptions::parse(
        "i2cp.dontPublishLeaseSet=false",
        ParseLimits::default(),
        false,
    )
    .unwrap();
    node.set_stream_policy(destination, public);
    let body = node.build_local_leaseset(destination).unwrap();
    let set = ghosts_i2p_protocol::lease_set::LeaseSet::parse(
        ghosts_i2p_protocol::lease_set::STANDARD,
        &body,
    )
    .unwrap();
    assert_eq!(set.flags(), Some(0));

    let text = "[gate]\ntype=server\nhost=127.0.0.1\nport=65000\nkeys=gate-keys.dat\ninbound.nickname=gate\noutbound.nickname=gate-out\n";
    let specs = parse_tunnels(text, ParseLimits::default()).unwrap();
    assert_eq!(specs[0].require_runtime_support(), Ok(()));
    node.set_stream_policy(destination, specs[0].destination_options.clone());
    assert_eq!(
        node.local_destination_nickname(destination).as_deref(),
        Some("gate")
    );
    node.shutdown();
}

#[test]
fn live_socks5_outproxy_relays_to_upstream_proxy() {
    use std::{
        io::{Read, Write},
        net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream},
        sync::mpsc,
        thread,
    };
    let upstream = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let (seen_tx, seen_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let (mut stream, _) = upstream.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        stream.write_all(&[5, 0]).unwrap();
        let mut head = [0u8; 5];
        stream.read_exact(&mut head).unwrap();
        assert_eq!(&head[..4], [5, 1, 0, 3]);
        let mut host = vec![0u8; usize::from(head[4])];
        stream.read_exact(&mut host).unwrap();
        let mut port = [0u8; 2];
        stream.read_exact(&mut port).unwrap();
        seen_tx
            .send((String::from_utf8(host).unwrap(), u16::from_be_bytes(port)))
            .unwrap();
        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        let mut data = [0u8; 4];
        stream.read_exact(&mut data).unwrap();
        stream.write_all(&data).unwrap();
    });

    let tmp = Fixture::new();
    let config = RouterConfig {
        socksproxy_outproxy_enabled: true,
        socksproxy_outproxy: "127.0.0.1".to_owned(),
        socksproxy_outproxy_port: upstream_addr.port(),
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "socks-outproxy").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut node = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let destination = node.create_local_destination().unwrap();
    let socks_addr = node
        .enable_socks_proxy(SocketAddr::from(([127, 0, 0, 1], 0)), destination)
        .unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let mut stream = StdTcpStream::connect(socks_addr).map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
            let mut selected = [0u8; 2];
            stream
                .read_exact(&mut selected)
                .map_err(|e| e.to_string())?;
            if selected != [5, 0] {
                return Err(format!("bad method selection {selected:?}"));
            }
            let mut request = vec![5, 1, 0, 3, 11];
            request.extend_from_slice(b"example.com");
            request.extend_from_slice(&80u16.to_be_bytes());
            stream.write_all(&request).map_err(|e| e.to_string())?;
            let mut reply = [0u8; 10];
            stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
            if reply != [5, 0, 0, 1, 0, 0, 0, 0, 0, 0] {
                return Err(format!("bad SOCKS5 reply {reply:?}"));
            }
            stream.write_all(b"ping").map_err(|e| e.to_string())?;
            let mut echoed = [0u8; 4];
            stream.read_exact(&mut echoed).map_err(|e| e.to_string())?;
            Ok(echoed.to_vec())
        })();
        let _ = tx.send(result);
    });

    let deadline = Instant::now() + Duration::from_secs(15);
    let answer = loop {
        node.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(Instant::now() < deadline, "SOCKS outproxy relay timed out");
    };
    assert_eq!(answer.unwrap(), b"ping");
    assert_eq!(
        seen_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
        ("example.com".to_owned(), 80)
    );
    server.join().unwrap();
    node.shutdown();
}

#[test]
fn live_socks_rejects_clearnet_without_outproxy() {
    use std::{
        io::{Read, Write},
        net::TcpStream as StdTcpStream,
        sync::mpsc,
        thread,
    };
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "socks-no-outproxy", 2);
    let destination = node.create_local_destination().unwrap();
    let socks_addr = node
        .enable_socks_proxy(SocketAddr::from(([127, 0, 0, 1], 0)), destination)
        .unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<u8, String> {
            let mut stream = StdTcpStream::connect(socks_addr).map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
            let mut selected = [0u8; 2];
            stream
                .read_exact(&mut selected)
                .map_err(|e| e.to_string())?;
            if selected != [5, 0] {
                return Err(format!("bad method selection {selected:?}"));
            }
            let mut request = vec![5, 1, 0, 3, 11];
            request.extend_from_slice(b"example.com");
            request.extend_from_slice(&80u16.to_be_bytes());
            stream.write_all(&request).map_err(|e| e.to_string())?;
            let mut reply = [0u8; 10];
            stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
            Ok(reply[1])
        })();
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let code = loop {
        node.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(
            Instant::now() < deadline,
            "clearnet SOCKS rejection timed out"
        );
    };
    assert_ne!(code.unwrap(), 0);
    node.shutdown();
}

#[test]
fn live_http_proxy_connect_and_get_relay_bytes() {
    type RelayResult = (Vec<u8>, Vec<u8>, Vec<u8>);
    use std::{
        io::{Read, Write},
        net::TcpStream as StdTcpStream,
        sync::mpsc,
        thread,
    };
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("http");
    let http_addr = a
        .enable_http_proxy(SocketAddr::from(([127, 0, 0, 1], 0)), da)
        .unwrap();
    let host = b32_name(db);
    let db_public = b.local_destination_public(db).unwrap();
    let db_b64 = {
        use ghosts_i2p_core::encoding::{Limits, base64_encode, base64_encoded_len};
        let cap = base64_encoded_len(db_public.len()).unwrap();
        let mut out = vec![0u8; cap];
        let n = base64_encode(
            &db_public,
            &mut out,
            Limits {
                input: db_public.len(),
                output: cap,
            },
        )
        .unwrap();
        out.truncate(n);
        String::from_utf8(out).unwrap()
    };
    let (tx, rx) = mpsc::channel();
    let client_host = host.clone();
    thread::spawn(move || {
        let result = (|| -> Result<RelayResult, String> {
            let mut s = StdTcpStream::connect(http_addr).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            let head =
                format!("CONNECT {client_host}:80 HTTP/1.1\r\nHost: {client_host}:80\r\n\r\n");
            s.write_all(head.as_bytes()).map_err(|e| e.to_string())?;
            let mut buf = Vec::new();
            let mut byte = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut byte).map_err(|e| e.to_string())?;
                buf.push(byte[0]);
            }
            if !buf.starts_with(b"HTTP/1.1 200") {
                return Err(format!("CONNECT failed: {}", String::from_utf8_lossy(&buf)));
            }
            s.write_all(b"http tunnel payload")
                .map_err(|e| e.to_string())?;
            let mut echoed = [0u8; 19];
            s.read_exact(&mut echoed).map_err(|e| e.to_string())?;
            drop(s);
            let mut get = StdTcpStream::connect(http_addr).map_err(|e| e.to_string())?;
            get.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            let request =
                format!("GET http://{client_host}/hello HTTP/1.1\r\nHost: {client_host}\r\n\r\n");
            get.write_all(request.as_bytes())
                .map_err(|e| e.to_string())?;
            let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            let mut got = vec![0u8; response.len()];
            get.read_exact(&mut got).map_err(|e| e.to_string())?;
            drop(get);
            let mut helper_request = format!(
                "GET http://helper.i2p/hello?i2paddresshelper={db_b64} HTTP/1.1\r\nHost: helper.i2p\r\nUser-Agent: SecretUA\r\n\r\n"
            );
            let mut helper = StdTcpStream::connect(http_addr).map_err(|e| e.to_string())?;
            helper
                .set_read_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            helper
                .write_all(helper_request.as_bytes())
                .map_err(|e| e.to_string())?;
            let mut got_helper = vec![0u8; response.len()];
            helper
                .read_exact(&mut got_helper)
                .map_err(|e| e.to_string())?;
            helper_request.clear();
            Ok((echoed.to_vec(), got, got_helper))
        })();
        let _ = tx.send(result);
    });
    let mut accepted = None;
    let deadline = Instant::now() + Duration::from_secs(20);
    let answer = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if accepted.is_some_and(|conn| {
            b.stream_state(conn) == Some(ghosts_i2p_destination::streaming::State::Closed)
        }) {
            accepted = None;
        }
        if accepted.is_none() {
            accepted = b.take_stream_accepted().into_iter().next();
        }
        if let Some(conn) = accepted {
            let data = b.stream_read(conn).unwrap();
            if !data.is_empty() {
                if data.starts_with(b"GET /hello") {
                    let response: &[u8] = if data
                        .windows(b"SecretUA".len())
                        .any(|window| window == b"SecretUA")
                    {
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 3\r\n\r\nbad"
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                    };
                    b.stream_write(conn, response).unwrap();
                } else {
                    b.stream_write(conn, &data).unwrap();
                }
            }
        }
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(Instant::now() < deadline, "HTTP relay did not complete");
    };
    let (echoed, response, helper_response) = answer.unwrap();
    assert_eq!(echoed, b"http tunnel payload");
    assert_eq!(response, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    assert_eq!(
        helper_response,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    );
    let _ = &host;
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_sam_v3_stream_connect_and_accept_relay_bytes() {
    use ghosts_i2p_core::encoding::{Limits, base64_encode};
    use std::{
        io::{Read, Write},
        net::TcpStream as StdTcpStream,
        sync::mpsc,
        thread,
    };
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("sam");
    let a_sam = a
        .enable_sam(SocketAddr::from(([127, 0, 0, 1], 0)), da)
        .unwrap();
    let b_sam = b
        .enable_sam(SocketAddr::from(([127, 0, 0, 1], 0)), db)
        .unwrap();
    let b64 = |bytes: Vec<u8>| -> String {
        let capacity = ghosts_i2p_core::encoding::base64_encoded_len(bytes.len()).unwrap();
        let mut out = vec![0u8; capacity];
        let n = base64_encode(
            &bytes,
            &mut out,
            Limits {
                input: bytes.len(),
                output: capacity,
            },
        )
        .unwrap();
        out.truncate(n);
        String::from_utf8(out).unwrap()
    };
    let da64 = b64(a.local_destination_public(da).unwrap());
    let db64 = b64(b.local_destination_public(db).unwrap());
    let db64_for_b = db64.clone();
    fn send_line(s: &mut StdTcpStream, line: &str) -> Result<(), String> {
        s.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        s.write_all(b"\n").map_err(|e| e.to_string())
    }
    fn read_line(s: &mut StdTcpStream) -> Result<String, String> {
        let mut out = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            s.read_exact(&mut byte).map_err(|e| e.to_string())?;
            if byte[0] == b'\n' {
                break;
            }
            out.push(byte[0]);
            if out.len() > 1024 {
                return Err("SAM line too long".into());
            }
        }
        if out.last() == Some(&b'\r') {
            out.pop();
        }
        Ok(String::from_utf8_lossy(&out).into_owned())
    }
    let b_join = thread::spawn(move || -> Result<(), String> {
        let mut s = StdTcpStream::connect(b_sam).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        send_line(&mut s, "HELLO VERSION MIN=3.0 MAX=3.3")?;
        if !read_line(&mut s)?.starts_with("HELLO REPLY RESULT=OK") {
            return Err("B HELLO failed".into());
        }
        send_line(
            &mut s,
            &format!("SESSION CREATE STYLE=STREAM ID=sb DESTINATION={db64_for_b}"),
        )?;
        if !read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
            return Err("B SESSION failed".into());
        }
        send_line(&mut s, "STREAM ACCEPT ID=sb")?;
        if !read_line(&mut s)?.starts_with("STREAM STATUS RESULT=OK") {
            return Err("B ACCEPT failed".into());
        }
        let mut buf = [0u8; 1024];
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        Ok(())
    });
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let mut s = StdTcpStream::connect(a_sam).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
            send_line(&mut s, "HELLO VERSION MIN=3.0 MAX=3.3")?;
            if !read_line(&mut s)?.starts_with("HELLO REPLY RESULT=OK") {
                return Err("A HELLO failed".into());
            }
            send_line(
                &mut s,
                &format!("SESSION CREATE STYLE=STREAM ID=sa DESTINATION={da64}"),
            )?;
            if !read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
                return Err("A SESSION failed".into());
            }
            send_line(&mut s, &format!("STREAM CONNECT ID=sa DESTINATION={db64}"))?;
            if !read_line(&mut s)?.starts_with("STREAM STATUS RESULT=OK") {
                return Err("A CONNECT failed".into());
            }
            s.write_all(b"sam stream data").map_err(|e| e.to_string())?;
            let mut echoed = [0u8; 15];
            s.read_exact(&mut echoed).map_err(|e| e.to_string())?;
            Ok(echoed.to_vec())
        })();
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(25);
    let answer = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(Instant::now() < deadline, "SAM relay did not complete");
    };
    assert_eq!(answer.unwrap(), b"sam stream data");
    // Keep polling briefly so teardown reaches both nodes before joining.
    for _ in 0..100 {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
    }
    assert!(b_join.join().unwrap().is_ok());
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_socks4a_proxy_relays_bytes_over_destination_stream() {
    use std::{
        io::{Read, Write},
        net::TcpStream as StdTcpStream,
        sync::mpsc,
        thread,
    };
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("socks4");
    let socks_addr = a
        .enable_socks_proxy(SocketAddr::from(([127, 0, 0, 1], 0)), da)
        .unwrap();
    let host = b32_name(db);
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let mut s = StdTcpStream::connect(socks_addr).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            let mut request = vec![4, 1, 0, 80, 0, 0, 0, 1, 0];
            request.extend_from_slice(host.as_bytes());
            request.push(0);
            s.write_all(&request).map_err(|e| e.to_string())?;
            let mut reply = [0u8; 8];
            s.read_exact(&mut reply).map_err(|e| e.to_string())?;
            if reply[1] != 90 {
                return Err(format!("SOCKS4a connect failed {reply:?}"));
            }
            s.write_all(b"ping4").map_err(|e| e.to_string())?;
            let mut echoed = [0u8; 5];
            s.read_exact(&mut echoed).map_err(|e| e.to_string())?;
            Ok(echoed.to_vec())
        })();
        let _ = tx.send(result);
    });
    let mut accepted = None;
    let deadline = Instant::now() + Duration::from_secs(20);
    let answer = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if accepted.is_none() {
            accepted = b.take_stream_accepted().into_iter().next();
        }
        if let Some(conn) = accepted {
            let data = b.stream_read(conn).unwrap();
            if !data.is_empty() {
                b.stream_write(conn, &data).unwrap();
            }
        }
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(Instant::now() < deadline, "SOCKS4a relay did not complete");
    };
    assert_eq!(answer.unwrap(), b"ping4");
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_i2cp_listener_creates_session_and_sends_destination_message() {
    use ghosts_i2p_client::i2cp::{
        CREATE_SESSION, GET_DATE, MESSAGE_PAYLOAD, MESSAGE_STATUS, MSG_ACCEPTED, PROTOCOL_BYTE,
        SEND_MESSAGE, SESSION_STATUS, SET_DATE, STATUS_CREATED, encode_frame,
    };
    use ghosts_i2p_protocol::identity::{KeyRole, PrivateKeys};
    use std::{
        io::{Read, Write},
        net::TcpStream as StdTcpStream,
        sync::mpsc,
        thread,
    };
    let (_tmp, mut a, mut b, mut x, _da, db) = setup_destination_pair("i2cp");
    let alice = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let mut signed = alice.identity().to_bytes();
    signed.extend_from_slice(&0u16.to_be_bytes());
    signed.extend_from_slice(&1000u64.to_be_bytes());
    let signature = alice.sign(&signed);
    signed.extend_from_slice(&signature);
    let ia = a.import_local_destination(alice).unwrap();
    let x_id = x.identity();
    assert_eq!(a.publish_local_leaseset(ia, &[x_id]).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.get_leaseset(ia).unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "I2CP dest LeaseSet not stored");
    }
    b.lookup_leaseset(ia).unwrap();
    loop {
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if b.get_leaseset(ia).unwrap().is_some()
            && !b.lookup_pending(ghosts_i2p_core::wire::RouterHash::from_bytes(
                *ia.as_bytes(),
            ))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "B could not fetch I2CP dest LeaseSet"
        );
    }
    let i2cp_addr = a
        .enable_i2cp(SocketAddr::from(([127, 0, 0, 1], 0)), ia)
        .unwrap();
    let bob_identity = b.local_destination_public(db).unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let mut s = StdTcpStream::connect(i2cp_addr).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            s.write_all(&[PROTOCOL_BYTE]).map_err(|e| e.to_string())?;
            let send_frame =
                |s: &mut StdTcpStream, kind: u8, payload: &[u8]| -> Result<(), String> {
                    let frame = encode_frame(kind, payload).map_err(|e| e.to_string())?;
                    s.write_all(&frame).map_err(|e| e.to_string())
                };
            let read_frame = |s: &mut StdTcpStream| -> Result<(u8, Vec<u8>), String> {
                let mut len = [0u8; 4];
                s.read_exact(&mut len).map_err(|e| e.to_string())?;
                let n = u32::from_be_bytes(len) as usize;
                let mut frame = vec![0u8; 1 + n];
                s.read_exact(&mut frame).map_err(|e| e.to_string())?;
                Ok((frame[0], frame[1..].to_vec()))
            };
            send_frame(&mut s, GET_DATE, &[])?;
            let (kind, payload) = read_frame(&mut s)?;
            if kind != SET_DATE || payload.len() < 9 {
                return Err(format!("bad SET_DATE {kind}"));
            }
            send_frame(&mut s, CREATE_SESSION, &signed)?;
            let (kind, payload) = read_frame(&mut s)?;
            if kind != SESSION_STATUS || payload.len() != 3 || payload[2] != STATUS_CREATED {
                return Err(format!("bad SESSION_STATUS {kind} {payload:?}"));
            }
            let session = u16::from_be_bytes([payload[0], payload[1]]);
            let mut send = session.to_be_bytes().to_vec();
            send.extend_from_slice(&bob_identity);
            send.extend_from_slice(&14u32.to_be_bytes());
            send.extend_from_slice(b"i2cp payload!!");
            send.extend_from_slice(&7u32.to_be_bytes());
            send_frame(&mut s, SEND_MESSAGE, &send)?;
            let (kind, payload) = read_frame(&mut s)?;
            if kind != MESSAGE_STATUS || payload.len() != 15 || payload[6] != MSG_ACCEPTED {
                return Err(format!("bad MESSAGE_STATUS {kind} {payload:?}"));
            }
            let (kind, payload) = read_frame(&mut s)?;
            if kind != MESSAGE_PAYLOAD || payload.len() < 10 {
                return Err(format!("bad MESSAGE_PAYLOAD {kind} {payload:?}"));
            }
            if u16::from_be_bytes([payload[0], payload[1]]) != session {
                return Err("MessagePayload session mismatch".into());
            }
            let len = u32::from_be_bytes(payload[6..10].try_into().unwrap()) as usize;
            if len != payload.len() - 10 || &payload[10..] != b"i2cp inbound" {
                return Err(format!(
                    "MessagePayload body mismatch len={len} body={:?}",
                    &payload[10..]
                ));
            }
            Ok(payload[10..].to_vec())
        })();
        let _ = tx.send(result);
    });
    let mut got_b = false;
    let mut sent_back = false;
    let mut thread_result = None;
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        let events = b.take_destination_received();
        if !got_b
            && events
                .iter()
                .any(|event| event.remote == ia && event.payload == b"i2cp payload!!")
        {
            got_b = true;
        }
        if got_b && !sent_back {
            let wall = SystemClock::default().wall().unwrap();
            let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
            let reply =
                Message::new(Kind::Data, MessageId::new(9001), expires, b"i2cp inbound").unwrap();
            b.start_destination_message(db, ia, &reply).unwrap();
            sent_back = true;
        }
        if thread_result.is_none()
            && let Ok(result) = rx.try_recv()
        {
            thread_result = Some(result);
        }
        if got_b && thread_result.is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "I2CP destination send timed out");
    }
    assert_eq!(thread_result.unwrap().unwrap(), b"i2cp inbound");
    assert!(got_b);
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_tcp_forwarder_relays_through_client_and_server_forwarders() {
    use std::{
        io::{Read, Write},
        net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream},
        sync::mpsc,
        thread,
    };
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("tcpfwd");
    let echo_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_thread = thread::spawn(move || {
        let (mut stream, _) = echo_listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).unwrap();
        stream.write_all(&buf[..n]).unwrap();
    });
    b.enable_tcp_server_forwarder(
        "server",
        SocketAddr::from(([127, 0, 0, 1], 9001)),
        db,
        echo_addr,
    )
    .unwrap();
    let client_addr = a
        .enable_tcp_client_forwarder("client", SocketAddr::from(([127, 0, 0, 1], 0)), da, db, 80)
        .unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let mut s = StdTcpStream::connect(client_addr).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            s.write_all(b"tcp forwarder data")
                .map_err(|e| e.to_string())?;
            let mut echoed = [0u8; 18];
            s.read_exact(&mut echoed).map_err(|e| e.to_string())?;
            Ok(echoed.to_vec())
        })();
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let answer = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(Instant::now() < deadline, "TCP forwarder relay timed out");
    };
    assert_eq!(answer.unwrap(), b"tcp forwarder data");
    echo_thread.join().unwrap();
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_udp_forwarder_relays_signed_datagrams_and_replies() {
    use std::net::UdpSocket as StdUdpSocket;
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("udpfwd");
    let forward_addr = a
        .enable_udp_forwarder(SocketAddr::from(([127, 0, 0, 1], 0)), da, db, 5353)
        .unwrap();
    let client = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_nonblocking(true).unwrap();
    client.send_to(b"ping udp", forward_addr).unwrap();
    let mut sent_reply = false;
    let deadline = Instant::now() + Duration::from_secs(20);
    let reply = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if !sent_reply {
            let events = b.take_destination_received();
            if !events.is_empty() {
                assert!(events.iter().any(|event| event.remote == da));
                b.send_destination_datagram(db, da, 5353, forward_addr.port(), b"pong udp")
                    .unwrap();
                sent_reply = true;
            }
        }
        let mut buf = [0u8; 1024];
        if let Ok((n, _)) = client.recv_from(&mut buf) {
            break buf[..n].to_vec();
        }
        assert!(Instant::now() < deadline, "UDP forwarder relay timed out");
    };
    assert_eq!(reply, b"pong udp");
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_node_combined_ntcp2_ssu2_addresses_and_ssu2_session() {
    use ghosts_i2p_protocol::router_info::{RouterInfo, Transport};
    let tmp = Fixture::new();
    let make = |name: &str, ntcp_public: [u8; 4], ssu2_public: [u8; 4]| -> LiveNode {
        let config = RouterConfig {
            network_id: 2,
            ..test_config()
        };
        let router = ghosts_i2p::router::Router::initialize(
            DataDir::create(tmp.path(), name).unwrap(),
            &config,
            SystemClock::default().wall().unwrap(),
        )
        .unwrap();
        LiveNode::new(
            router,
            &config,
            LiveSettings {
                listen: SocketAddr::from(([127, 0, 0, 1], 0)),
                advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ntcp_public)), 0)),
                ssu2_listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                ssu2_advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ssu2_public)), 0)),
                ..LiveSettings::default()
            },
            None,
        )
        .unwrap()
    };
    let mut a = make("dual-a", [8, 8, 8, 8], [8, 8, 8, 9]);
    let mut b = make("dual-b", [8, 8, 4, 4], [8, 8, 4, 5]);
    let now = SystemClock::default().wall().unwrap();
    for node in [&a, &b] {
        let info = RouterInfo::parse(node.descriptor()).unwrap();
        assert_eq!(info.capabilities(), Some("LR"));
        assert_eq!(info.options().get("router.version"), Some(&"0.9.71"));
        let mut ntcp2 = false;
        let mut ssu2 = false;
        for address in info.addresses() {
            match address.transport {
                Transport::Ntcp2 => ntcp2 = address.check(now).is_ok(),
                Transport::Ssu2 => {
                    assert_eq!(address.options.get("caps"), Some(&"BC"));
                    let checked = address.check(now).unwrap();
                    assert!(checked.caps.testing && checked.caps.introducer);
                    ssu2 = true;
                }
                Transport::Unknown(_) => {}
            }
        }
        assert!(ntcp2, "missing valid NTCP2 address");
        assert!(ssu2, "missing valid SSU2 address");
    }
    let a_id = a.identity();
    let b_id = b.identity();
    let b_ssu2 = b.ssu2_listener_addr().unwrap();
    assert_eq!(
        a.connect_ssu2(b.descriptor().to_vec(), b_ssu2).unwrap(),
        b_id
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "LiveNode SSU2 handshake timed out"
        );
    }
    a.send_data(b_id, MessageId::new(88), b"dual transport")
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(b.take_received());
        if got.iter().any(|message| message.kind == Kind::Data) {
            break;
        }
        assert!(Instant::now() < deadline, "LiveNode SSU2 data timed out");
    }
    let message = got.into_iter().find(|m| m.kind == Kind::Data).unwrap();
    assert_eq!(message.peer, a_id);
    assert_eq!(message.id, MessageId::new(88));
    assert_eq!(&message.payload[4..], b"dual transport");
    b.send_data(a_id, MessageId::new(89), b"dual reply")
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(a.take_received());
        if got.iter().any(|message| message.kind == Kind::Data) {
            break;
        }
        assert!(Instant::now() < deadline, "LiveNode SSU2 reply timed out");
    }
    let reply = got.into_iter().find(|m| m.kind == Kind::Data).unwrap();
    assert_eq!(reply.peer, b_id);
    assert_eq!(reply.id, MessageId::new(89));
    assert_eq!(&reply.payload[4..], b"dual reply");
    a.send_ssu2_path_challenge(&b_id).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.ssu2_reachability(false)
            == Some(ghosts_i2p_transport::ssu2::reachability::ReachStatus::Reachable)
        {
            break;
        }
        assert!(Instant::now() < deadline, "SSU2 path challenge timed out");
    }
    assert_eq!(a.ssu2_active_peer_tests(), Some(0));
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_outbound_build_reply_uses_inbound_reply_tunnel() {
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(
        &tmp,
        "reply-a",
        2,
        LiveSettings {
            tunnel_quantity: 0,
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut x = live_node_with_settings(
        &tmp,
        "reply-x",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut y = live_node_with_settings(
        &tmp,
        "reply-y",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 10)), 0)),
            accept_transit: true,
            ..base
        },
    );
    let a_id = a.identity();
    let x_id = x.identity();
    let y_id = y.identity();
    connect_pair(&mut a, &mut x, x_id, a_id);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if a.inbound_tunnel_count() == 1 && a.established_peers().contains(&x_id) {
            break;
        }
        assert!(Instant::now() < deadline, "inbound reply tunnel not ready");
    }
    // Add a separate outbound hop and connect it to the inbound gateway so the
    // build endpoint can deliver its reply TunnelGateway to X.
    connect_pair(&mut a, &mut y, y_id, a_id);
    connect_pair(&mut y, &mut x, x_id, y_id);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        y.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&y_id)
            && y.established_peers().contains(&x_id)
            && x.established_peers().contains(&y_id)
            && a.established_peers().contains(&x_id)
        {
            break;
        }
        assert!(Instant::now() < deadline, "reply tunnel peers not ready");
    }
    a.enable_outbound_tunnels(1, 1).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        y.poll_once(Duration::from_millis(2)).unwrap();
        if a.tunnel_active() == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "outbound build reply via inbound tunnel timed out"
        );
    }
    a.shutdown();
    x.shutdown();
    y.shutdown();
}

fn sam_b64(bytes: Vec<u8>) -> String {
    use ghosts_i2p_core::encoding::{Limits, base64_encode};
    let capacity = ghosts_i2p_core::encoding::base64_encoded_len(bytes.len()).unwrap();
    let mut out = vec![0u8; capacity];
    let n = base64_encode(
        &bytes,
        &mut out,
        Limits {
            input: bytes.len(),
            output: capacity,
        },
    )
    .unwrap();
    out.truncate(n);
    String::from_utf8(out).unwrap()
}

fn sam_send_line(s: &mut std::net::TcpStream, line: &str) -> Result<(), String> {
    use std::io::Write;
    s.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
    s.write_all(b"\n").map_err(|e| e.to_string())
}

fn sam_read_line(s: &mut std::net::TcpStream) -> Result<String, String> {
    use std::io::Read;
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        s.read_exact(&mut byte).map_err(|e| e.to_string())?;
        if byte[0] == b'\n' {
            break;
        }
        out.push(byte[0]);
        if out.len() > 2048 {
            return Err("SAM line too long".into());
        }
    }
    if out.last() == Some(&b'\r') {
        out.pop();
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[test]
fn live_sam_v3_datagram_session_sends_and_receives_repliable_datagrams() {
    use std::{
        io::{Read, Write},
        net::TcpStream as StdTcpStream,
        sync::mpsc,
        thread,
    };
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("sam-dg");
    let a_sam = a
        .enable_sam(SocketAddr::from(([127, 0, 0, 1], 0)), da)
        .unwrap();
    let b_sam = b
        .enable_sam(SocketAddr::from(([127, 0, 0, 1], 0)), db)
        .unwrap();
    let da64 = sam_b64(a.local_destination_public(da).unwrap());
    let db64 = sam_b64(b.local_destination_public(db).unwrap());
    let (ready_tx, ready_rx) = mpsc::channel();
    let (b_tx, b_rx) = mpsc::channel();
    let b_db64 = db64.clone();
    let b_da64 = da64.clone();
    let b_join = thread::spawn(move || -> Result<(String, Vec<u8>), String> {
        let mut s = StdTcpStream::connect(b_sam).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        sam_send_line(&mut s, "HELLO VERSION MIN=3.0 MAX=3.3")?;
        if !sam_read_line(&mut s)?.starts_with("HELLO REPLY RESULT=OK") {
            return Err("B HELLO failed".into());
        }
        sam_send_line(
            &mut s,
            &format!("SESSION CREATE STYLE=DATAGRAM ID=sb DESTINATION={b_db64}"),
        )?;
        if !sam_read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
            return Err("B SESSION failed".into());
        }
        let _ = ready_tx.send(());
        let line = sam_read_line(&mut s)?;
        let size = line
            .split_whitespace()
            .find_map(|token| token.strip_prefix("SIZE="))
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or_else(|| format!("missing SIZE in {line}"))?;
        if !line.starts_with("DATAGRAM RECEIVED ") || !line.contains(&b_da64) {
            return Err(format!("bad DATAGRAM RECEIVED line {line}"));
        }
        let mut payload = vec![0u8; size];
        s.read_exact(&mut payload).map_err(|e| e.to_string())?;
        let reply = b"reply-dg!";
        sam_send_line(
            &mut s,
            &format!(
                "DATAGRAM SEND ID=sb DESTINATION={b_da64} SIZE={}",
                reply.len()
            ),
        )?;
        s.write_all(reply).map_err(|e| e.to_string())?;
        let _ = b_tx.send(());
        Ok((line, payload))
    });
    let (a_tx, a_rx) = mpsc::channel();
    let a_da64 = da64.clone();
    let a_db64 = db64.clone();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let _ = ready_rx.recv_timeout(Duration::from_secs(10));
            let mut s = StdTcpStream::connect(a_sam).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
            sam_send_line(&mut s, "HELLO VERSION MIN=3.0 MAX=3.3")?;
            if !sam_read_line(&mut s)?.starts_with("HELLO REPLY RESULT=OK") {
                return Err("A HELLO failed".into());
            }
            sam_send_line(
                &mut s,
                &format!("SESSION CREATE STYLE=DATAGRAM ID=sa DESTINATION={a_da64}"),
            )?;
            if !sam_read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
                return Err("A SESSION failed".into());
            }
            let payload = b"hello sam dg";
            sam_send_line(
                &mut s,
                &format!(
                    "DATAGRAM SEND ID=sa DESTINATION={a_db64} SIZE={}",
                    payload.len()
                ),
            )?;
            s.write_all(payload).map_err(|e| e.to_string())?;
            let line = sam_read_line(&mut s)?;
            let size = line
                .split_whitespace()
                .find_map(|token| token.strip_prefix("SIZE="))
                .and_then(|v| v.parse::<usize>().ok())
                .ok_or_else(|| format!("missing SIZE in {line}"))?;
            if !line.starts_with("DATAGRAM RECEIVED ") || !line.contains(&db64) {
                return Err(format!("bad A DATAGRAM RECEIVED line {line}"));
            }
            let mut reply = vec![0u8; size];
            s.read_exact(&mut reply).map_err(|e| e.to_string())?;
            Ok(reply)
        })();
        let _ = a_tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let answer = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = a_rx.try_recv() {
            break result;
        }
        assert!(
            Instant::now() < deadline,
            "SAM datagram relay did not complete"
        );
    };
    assert_eq!(answer.unwrap(), b"reply-dg!");
    let (line, payload) = b_join.join().unwrap().unwrap();
    assert!(line.contains("FROM_PORT=0"));
    assert_eq!(payload, b"hello sam dg");
    let _ = b_rx.try_recv();
    for _ in 0..50 {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
    }
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_sam_v3_raw_session_sends_and_receives_raw_datagrams() {
    use std::{
        io::{Read, Write},
        net::TcpStream as StdTcpStream,
        sync::mpsc,
        thread,
    };
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("sam-raw");
    let a_sam = a
        .enable_sam(SocketAddr::from(([127, 0, 0, 1], 0)), da)
        .unwrap();
    let b_sam = b
        .enable_sam(SocketAddr::from(([127, 0, 0, 1], 0)), db)
        .unwrap();
    let da64 = sam_b64(a.local_destination_public(da).unwrap());
    let db64 = sam_b64(b.local_destination_public(db).unwrap());
    let (ready_tx, ready_rx) = mpsc::channel();
    let b_db64 = db64.clone();
    let b_da64 = da64.clone();
    let b_join = thread::spawn(move || -> Result<Vec<u8>, String> {
        let mut s = StdTcpStream::connect(b_sam).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        sam_send_line(&mut s, "HELLO VERSION MIN=3.0 MAX=3.3")?;
        if !sam_read_line(&mut s)?.starts_with("HELLO REPLY RESULT=OK") {
            return Err("B HELLO failed".into());
        }
        sam_send_line(
            &mut s,
            &format!("SESSION CREATE STYLE=RAW ID=rb DESTINATION={b_db64}"),
        )?;
        if !sam_read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
            return Err("B raw SESSION failed".into());
        }
        let _ = ready_tx.send(());
        let line = sam_read_line(&mut s)?;
        let size = line
            .split_whitespace()
            .find_map(|token| token.strip_prefix("SIZE="))
            .and_then(|v| v.parse::<usize>().ok())
            .ok_or_else(|| format!("missing SIZE in {line}"))?;
        if !line.starts_with("RAW RECEIVED ") {
            return Err(format!("bad RAW RECEIVED line {line}"));
        }
        let mut payload = vec![0u8; size];
        s.read_exact(&mut payload).map_err(|e| e.to_string())?;
        let reply = b"raw-reply";
        sam_send_line(
            &mut s,
            &format!("RAW SEND ID=rb DESTINATION={b_da64} SIZE={}", reply.len()),
        )?;
        s.write_all(reply).map_err(|e| e.to_string())?;
        Ok(payload)
    });
    let (a_tx, a_rx) = mpsc::channel();
    let a_da64 = da64.clone();
    let a_db64 = db64.clone();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let _ = ready_rx.recv_timeout(Duration::from_secs(10));
            let mut s = StdTcpStream::connect(a_sam).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
            sam_send_line(&mut s, "HELLO VERSION MIN=3.0 MAX=3.3")?;
            if !sam_read_line(&mut s)?.starts_with("HELLO REPLY RESULT=OK") {
                return Err("A HELLO failed".into());
            }
            sam_send_line(
                &mut s,
                &format!("SESSION CREATE STYLE=RAW ID=ra DESTINATION={a_da64}"),
            )?;
            if !sam_read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
                return Err("A raw SESSION failed".into());
            }
            let payload = b"raw request";
            sam_send_line(
                &mut s,
                &format!("RAW SEND ID=ra DESTINATION={a_db64} SIZE={}", payload.len()),
            )?;
            s.write_all(payload).map_err(|e| e.to_string())?;
            let line = sam_read_line(&mut s)?;
            let size = line
                .split_whitespace()
                .find_map(|token| token.strip_prefix("SIZE="))
                .and_then(|v| v.parse::<usize>().ok())
                .ok_or_else(|| format!("missing SIZE in {line}"))?;
            if !line.starts_with("RAW RECEIVED ") {
                return Err(format!("bad A RAW RECEIVED line {line}"));
            }
            let mut reply = vec![0u8; size];
            s.read_exact(&mut reply).map_err(|e| e.to_string())?;
            Ok(reply)
        })();
        let _ = a_tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let answer = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = a_rx.try_recv() {
            break result;
        }
        assert!(Instant::now() < deadline, "SAM raw relay did not complete");
    };
    assert_eq!(answer.unwrap(), b"raw-reply");
    assert_eq!(b_join.join().unwrap().unwrap(), b"raw request");
    for _ in 0..50 {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
    }
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_node_sntp_consensus_adjusts_protocol_time() {
    use std::net::UdpSocket as StdUdpSocket;
    let tmp = Fixture::new();
    let mut ports = Vec::new();
    let mut servers = Vec::new();
    for octet in 2u8..=4u8 {
        let socket = StdUdpSocket::bind((std::net::Ipv4Addr::new(127, 0, 0, octet), 0)).unwrap();
        let addr = socket.local_addr().unwrap();
        ports.push(addr);
        let handle = std::thread::spawn(move || {
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut request = [0u8; 48];
            let (n, from) = socket.recv_from(&mut request).unwrap();
            assert_eq!(n, 48);
            let now = SystemClock::default().wall().unwrap();
            let server_ms = now.millis() + 700;
            let ntp_seconds = (server_ms / 1000 + 2_208_988_800) as u32;
            let ntp_fraction = (((server_ms % 1000) << 32) / 1000) as u32;
            let mut stamp = [0u8; 8];
            stamp[..4].copy_from_slice(&ntp_seconds.to_be_bytes());
            stamp[4..].copy_from_slice(&ntp_fraction.to_be_bytes());
            let mut response = [0u8; 48];
            response[0] = 0x24;
            response[1] = 1;
            response[24..32].copy_from_slice(&request[40..48]);
            response[16..24].copy_from_slice(&stamp);
            response[32..40].copy_from_slice(&stamp);
            response[40..48].copy_from_slice(&stamp);
            socket.send_to(&response, from).unwrap();
        });
        servers.push(handle);
    }
    let config = RouterConfig {
        network_id: 2,
        ntp_enabled: true,
        ntp_servers: ports.iter().map(|addr| addr.to_string()).collect(),
        ntp_interval_hours: 1,
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "ntp").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut node = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        node.poll_once(Duration::from_millis(20)).unwrap();
        if node.ntp_offset_ms() != 0 {
            break;
        }
        assert!(Instant::now() < deadline, "SNTP consensus timed out");
        std::thread::sleep(Duration::from_millis(20));
    }
    let offset = node.ntp_offset_ms();
    assert!(
        (300..=1100).contains(&offset),
        "unexpected SNTP offset {offset}"
    );
    for server in servers {
        server.join().unwrap();
    }
    node.shutdown();
}

#[test]
fn live_tunnel_config_activates_client_and_server_forwarders() {
    use ghosts_i2p_core::config::{ParseLimits, parse_tunnels};
    use std::{
        io::{Read, Write},
        net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream},
        sync::mpsc,
        thread,
    };
    let (tmp, mut a, mut b, mut x, _da, db) = setup_destination_pair("cfg-fwd");
    let echo_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_thread = thread::spawn(move || {
        let (mut stream, _) = echo_listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).unwrap();
        stream.write_all(&buf[..n]).unwrap();
    });
    let hosts_path = tmp.path().join("hosts.txt");
    std::fs::write(
        &hosts_path,
        format!(
            "bob.i2p={}\n",
            sam_b64(b.local_destination_public(db).unwrap())
        ),
    )
    .unwrap();
    assert_eq!(a.load_hosts_file(&hosts_path).unwrap(), 1);
    assert_eq!(
        a.address_book_mut().resolve("bob.i2p").unwrap(),
        Some(ghosts_i2p_core::wire::DestinationHash::from_bytes(
            *db.as_bytes()
        ))
    );
    let free = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let listen_port = free.local_addr().unwrap().port();
    drop(free);
    let text = format!(
        "[server]\ntype=server\nhost=127.0.0.1\nport={}\nkeys=transient\ninport=9001\ninbound.length=1\noutbound.length=1\ninbound.quantity=1\noutbound.quantity=1\n[client]\ntype=client\naddress=127.0.0.1\nport={listen_port}\ndestination=bob.i2p\ndestinationport=80\ninbound.length=1\noutbound.length=1\ninbound.quantity=1\noutbound.quantity=1\n",
        echo_addr.port()
    );
    let specs = parse_tunnels(&text, ParseLimits::default()).unwrap();
    let server = specs.iter().find(|spec| spec.server).unwrap();
    let client = specs.iter().find(|spec| !spec.server).unwrap();
    assert_eq!(
        b.apply_tunnel_specs(std::slice::from_ref(server)).unwrap(),
        1
    );
    assert_eq!(
        a.apply_tunnel_specs(std::slice::from_ref(client)).unwrap(),
        1
    );
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let mut s =
                StdTcpStream::connect(("127.0.0.1", listen_port)).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            s.write_all(b"configured forwarder")
                .map_err(|e| e.to_string())?;
            let mut echoed = [0u8; 20];
            s.read_exact(&mut echoed).map_err(|e| e.to_string())?;
            Ok(echoed.to_vec())
        })();
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(25);
    let answer = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(
            Instant::now() < deadline,
            "configured TCP forwarder relay timed out"
        );
    };
    assert_eq!(answer.unwrap(), b"configured forwarder");
    echo_thread.join().unwrap();
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_sam_v3_udp_forwarding_and_master_subsession() {
    use std::{
        net::{TcpStream as StdTcpStream, UdpSocket as StdUdpSocket},
        sync::mpsc,
        thread,
    };
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("sam-udp");
    let a_sam = a
        .enable_sam(SocketAddr::from(([127, 0, 0, 1], 0)), da)
        .unwrap();
    let b_sam = b
        .enable_sam(SocketAddr::from(([127, 0, 0, 1], 0)), db)
        .unwrap();
    let a_sam_udp = a
        .enable_sam_udp(SocketAddr::from(([127, 0, 0, 1], 0)), da)
        .unwrap();
    let b_sam_udp = b
        .enable_sam_udp(SocketAddr::from(([127, 0, 0, 1], 0)), db)
        .unwrap();
    let a_client = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let b_client = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    a_client.set_nonblocking(true).unwrap();
    b_client.set_nonblocking(true).unwrap();
    let a_port = a_client.local_addr().unwrap().port();
    let b_port = b_client.local_addr().unwrap().port();
    let da64 = sam_b64(a.local_destination_public(da).unwrap());
    let db64 = sam_b64(b.local_destination_public(db).unwrap());
    let (ready_tx, ready_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let spawn_session = |addr: SocketAddr,
                         master: String,
                         sub: String,
                         dest: String,
                         forward_port: u16,
                         ready: mpsc::Sender<()>,
                         done: mpsc::Receiver<()>|
     -> thread::JoinHandle<Result<(), String>> {
        let done = std::sync::Mutex::new(done);
        thread::spawn(move || -> Result<(), String> {
            let mut s = StdTcpStream::connect(addr).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
            sam_send_line(&mut s, "HELLO VERSION MIN=3.3 MAX=3.3")?;
            if !sam_read_line(&mut s)?.starts_with("HELLO REPLY RESULT=OK") {
                return Err("SAM UDP HELLO failed".into());
            }
            sam_send_line(
                &mut s,
                &format!("SESSION CREATE STYLE=MASTER ID={master} DESTINATION={dest}"),
            )?;
            if !sam_read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
                return Err("SAM MASTER CREATE failed".into());
            }
            sam_send_line(
                &mut s,
                &format!("SESSION ADD STYLE=DATAGRAM ID={sub} HOST=127.0.0.1 PORT={forward_port}"),
            )?;
            if !sam_read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
                return Err("SAM ADD failed".into());
            }
            let _ = ready.send(());
            let _ = done.lock().unwrap().recv_timeout(Duration::from_secs(20));
            Ok(())
        })
    };
    let a_join = spawn_session(
        a_sam,
        "ma".into(),
        "sa".into(),
        da64.clone(),
        a_port,
        ready_tx.clone(),
        done_rx,
    );
    // Second receiver must share the same done broadcast; use a separate
    // channel pair via a small helper clone.
    let (done_tx_b, done_rx_b) = mpsc::channel();
    let b_join = {
        let addr = b_sam;
        let master = "mb".to_owned();
        let sub = "sb".to_owned();
        let dest = db64.clone();
        let ready = ready_tx.clone();
        thread::spawn(move || -> Result<(), String> {
            let mut s = StdTcpStream::connect(addr).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
            sam_send_line(&mut s, "HELLO VERSION MIN=3.3 MAX=3.3")?;
            if !sam_read_line(&mut s)?.starts_with("HELLO REPLY RESULT=OK") {
                return Err("SAM UDP HELLO failed".into());
            }
            sam_send_line(
                &mut s,
                &format!("SESSION CREATE STYLE=MASTER ID={master} DESTINATION={dest}"),
            )?;
            if !sam_read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
                return Err("SAM MASTER CREATE failed".into());
            }
            sam_send_line(
                &mut s,
                &format!("SESSION ADD STYLE=DATAGRAM ID={sub} HOST=127.0.0.1 PORT={b_port}"),
            )?;
            if !sam_read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
                return Err("SAM ADD failed".into());
            }
            let _ = ready.send(());
            let _ = done_rx_b.recv_timeout(Duration::from_secs(20));
            Ok(())
        })
    };
    let mut ready_count = 0usize;
    let mut sent_udp = false;
    let mut got_b = false;
    let mut sent_reply = false;
    let deadline = Instant::now() + Duration::from_secs(25);
    let reply_payload = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        while ready_rx.try_recv().is_ok() {
            ready_count += 1;
        }
        if ready_count == 2 && !sent_udp {
            a_client
                .send_to(
                    format!("sa {db64}\nhello-udp-forward").as_bytes(),
                    a_sam_udp,
                )
                .unwrap();
            sent_udp = true;
        }
        if !got_b {
            let mut buf = [0u8; 4096];
            if let Ok((n, _)) = b_client.recv_from(&mut buf) {
                let packet = &buf[..n];
                let expected = format!("{da64}\n");
                assert!(
                    packet.starts_with(expected.as_bytes()),
                    "unexpected SAM UDP packet: {:?}",
                    String::from_utf8_lossy(packet)
                );
                assert_eq!(&packet[expected.len()..], b"hello-udp-forward");
                got_b = true;
            }
        }
        if got_b && !sent_reply {
            b_client
                .send_to(format!("sb {da64}\nudp-reply").as_bytes(), b_sam_udp)
                .unwrap();
            sent_reply = true;
        }
        if sent_reply {
            let mut buf = [0u8; 4096];
            if let Ok((n, _)) = a_client.recv_from(&mut buf) {
                let packet = &buf[..n];
                let expected = format!("{db64}\n");
                assert!(
                    packet.starts_with(expected.as_bytes()),
                    "unexpected SAM UDP reply: {:?}",
                    String::from_utf8_lossy(packet)
                );
                break packet[expected.len()..].to_vec();
            }
        }
        assert!(Instant::now() < deadline, "SAM UDP forwarding timed out");
    };
    assert_eq!(reply_payload, b"udp-reply");
    let _ = done_tx.send(());
    let _ = done_tx_b.send(());
    let _ = done_rx; // keep channel imported/owned
    a_join.join().unwrap().unwrap();
    b_join.join().unwrap().unwrap();
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_node_reloads_config_file_and_rejects_restart_settings() {
    use ghosts_i2p_core::config::ParseLimits;
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
    };
    fn call(node: &mut LiveNode, socket: &std::path::Path, request: &str) -> String {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.set_nonblocking(true).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut out = Vec::new();
        loop {
            node.poll_once(Duration::from_millis(5)).unwrap();
            let mut buffer = [0u8; 4096];
            match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buffer[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("control read failed: {error}"),
            }
            assert!(Instant::now() < deadline, "control call timed out");
        }
        String::from_utf8(out).unwrap()
    }
    let tmp = Fixture::new();
    let config_path = tmp.path().join("reload.conf");
    std::fs::write(
        &config_path,
        "bandwidth=64\nloglevel=info\npersist.profiles=true\npersist.addressbook=true\npersist.netdbinterval=60\nlimits.transittunnels=64\nnotransit=false\nhttp.enabled=false\nhttpproxy.enabled=false\nsocksproxy.enabled=false\nsam.enabled=false\nssu2.enabled=false\nupnp.enabled=false\naddressbook.defaulturl=\naddressbook.subscriptions=\n",
    )
    .unwrap();
    let config = RouterConfig::load(
        "bandwidth=64\nloglevel=info\npersist.profiles=true\npersist.addressbook=true\npersist.netdbinterval=60\nlimits.transittunnels=64\nnotransit=false\nhttp.enabled=false\nhttpproxy.enabled=false\nsocksproxy.enabled=false\nsam.enabled=false\nssu2.enabled=false\nupnp.enabled=false\naddressbook.defaulturl=\naddressbook.subscriptions=\n",
        &[],
        ParseLimits::default(),
    )
    .unwrap();
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "reload").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut node = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            accept_transit: true,
            config_path: Some(config_path.clone()),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let destination = node.create_local_destination().unwrap();
    node.enable_socks_proxy(SocketAddr::from(([127, 0, 0, 1], 0)), destination)
        .unwrap();
    let socket = tmp.path().join("reload-control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    node.attach_control_socket(listener).unwrap();
    let config = call(
        &mut node,
        &socket,
        r#"{"id":1,"method":"ConfigGet","params":{}}"#,
    );
    assert!(config.contains(r#""BandwidthKbps":64"#), "{config}");
    assert!(config.contains(r#""LogLevel":"info""#), "{config}");
    assert!(
        config.contains(r#""ConfigPathConfigured":true"#),
        "{config}"
    );
    assert!(config.contains(r#""PersistProfiles":true"#), "{config}");
    assert!(config.contains(r#""PersistAddressbook":true"#), "{config}");
    assert!(
        config.contains(r#""PersistNetdbIntervalSeconds":60"#),
        "{config}"
    );
    assert!(config.contains(r#""TrustEnabled":false"#), "{config}");
    assert!(config.contains(r#""TrustRouters":[]"#), "{config}");
    assert!(config.contains(r#""Notransit":false"#), "{config}");
    assert!(config.contains(r#""MaxTransitTunnels":64"#), "{config}");

    assert!(node.transit_enabled());
    std::fs::write(
        &config_path,
        "bandwidth=192\nloglevel=debug\nshare=0\npersist.profiles=false\npersist.addressbook=false\npersist.netdbinterval=30\nlimits.transittunnels=32\nnotransit=false\nnettime.enabled=true\nnettime.ntpservers=127.0.0.2:123,127.0.0.3:123,127.0.0.4:123\nnettime.ntpsyncinterval=1\nhttp.enabled=false\nhttpproxy.enabled=false\nsocksproxy.enabled=false\nsam.enabled=false\nssu2.enabled=false\nupnp.enabled=false\naddressbook.defaulturl=\naddressbook.subscriptions=\n",
    )
    .unwrap();
    let reload = call(
        &mut node,
        &socket,
        r#"{"id":2,"method":"RouterManager","params":{"Reload":null}}"#,
    );
    assert!(reload.contains(r#""ReloadRequested":true"#), "{reload}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let config = call(
        &mut node,
        &socket,
        r#"{"id":3,"method":"ConfigGet","params":{}}"#,
    );
    assert!(config.contains(r#""BandwidthKbps":192"#), "{config}");
    assert!(config.contains(r#""LogLevel":"debug""#), "{config}");
    assert!(config.contains(r#""Share":0"#), "{config}");
    assert!(config.contains(r#""NtpEnabled":true"#), "{config}");
    assert!(
        config.contains(r#""NtpServers":["127.0.0.2:123","127.0.0.3:123","127.0.0.4:123"]"#),
        "{config}"
    );
    assert!(config.contains(r#""NtpIntervalHours":1"#), "{config}");
    assert!(config.contains(r#""PersistProfiles":false"#), "{config}");
    assert!(config.contains(r#""PersistAddressbook":false"#), "{config}");
    assert!(
        config.contains(r#""PersistNetdbIntervalSeconds":30"#),
        "{config}"
    );
    assert!(config.contains(r#""MaxTransitTunnels":32"#), "{config}");
    assert!(config.contains(r#""LastReload":{"ok":true"#), "{config}");
    assert!(!node.transit_enabled());
    assert!(node.ntp_active());

    // Re-enabling transit share hot-applies without a restart.
    std::fs::write(
        &config_path,
        "bandwidth=192\nloglevel=debug\nshare=50\nlimits.transittunnels=32\nnotransit=false\nhttp.enabled=false\nhttpproxy.enabled=false\nsocksproxy.enabled=false\nsam.enabled=false\nssu2.enabled=false\nupnp.enabled=false\naddressbook.defaulturl=\naddressbook.subscriptions=\n",
    )
    .unwrap();
    let reload = call(
        &mut node,
        &socket,
        r#"{"id":8,"method":"RouterManager","params":{"Reload":null}}"#,
    );
    assert!(reload.contains(r#""ReloadRequested":true"#), "{reload}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let config = call(
        &mut node,
        &socket,
        r#"{"id":9,"method":"ConfigGet","params":{}}"#,
    );
    assert!(config.contains(r#""Share":50"#), "{config}");
    assert!(config.contains(r#""NtpEnabled":false"#), "{config}");
    assert!(config.contains(r#""Notransit":false"#), "{config}");
    assert!(config.contains(r#""MaxTransitTunnels":32"#), "{config}");
    assert!(node.transit_enabled());
    assert!(!node.ntp_active());

    // notransit disables transit even with a nonzero share and re-enables live.
    std::fs::write(
        &config_path,
        "bandwidth=192\nloglevel=debug\nshare=50\nlimits.transittunnels=32\nnotransit=true\nhttp.enabled=false\nhttpproxy.enabled=false\nsocksproxy.enabled=false\nsam.enabled=false\nssu2.enabled=false\nupnp.enabled=false\naddressbook.defaulturl=\naddressbook.subscriptions=\n",
    )
    .unwrap();
    let reload = call(
        &mut node,
        &socket,
        r#"{"id":17,"method":"RouterManager","params":{"Reload":null}}"#,
    );
    assert!(reload.contains(r#""ReloadRequested":true"#), "{reload}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let config = call(
        &mut node,
        &socket,
        r#"{"id":18,"method":"ConfigGet","params":{}}"#,
    );
    assert!(config.contains(r#""Notransit":true"#), "{config}");
    assert!(config.contains(r#""Share":50"#), "{config}");
    assert!(!node.transit_enabled());
    std::fs::write(
        &config_path,
        "bandwidth=192\nloglevel=debug\nshare=50\nlimits.transittunnels=32\nnotransit=false\nhttp.enabled=false\nhttpproxy.enabled=false\nsocksproxy.enabled=false\nsam.enabled=false\nssu2.enabled=false\nupnp.enabled=false\naddressbook.defaulturl=\naddressbook.subscriptions=\n",
    )
    .unwrap();
    let reload = call(
        &mut node,
        &socket,
        r#"{"id":19,"method":"RouterManager","params":{"Reload":null}}"#,
    );
    assert!(reload.contains(r#""ReloadRequested":true"#), "{reload}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let config = call(
        &mut node,
        &socket,
        r#"{"id":20,"method":"ConfigGet","params":{}}"#,
    );
    assert!(config.contains(r#""Notransit":false"#), "{config}");
    assert!(node.transit_enabled());
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":6,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(snapshot.contains(r#""Revision":"#), "{snapshot}");
    assert!(snapshot.contains(r#""BandwidthKbps":192"#), "{snapshot}");
    assert!(
        snapshot.contains(r#""name":"SOCKS","kind":"socks","enabled":true"#),
        "{snapshot}"
    );
    assert!(snapshot.contains(r#""Logs":[{"time":"#), "{snapshot}");
    let logs = call(
        &mut node,
        &socket,
        r#"{"id":7,"method":"LogsTail","params":{"Limit":10}}"#,
    );
    assert!(logs.contains("live runtime started"), "{logs}");
    assert!(logs.contains("configuration reload requested"), "{logs}");
    assert!(logs.contains("configuration applied"), "{logs}");

    std::fs::write(&config_path, "port=1234\n").unwrap();
    let _ = call(
        &mut node,
        &socket,
        r#"{"id":4,"method":"RouterManager","params":{"Reload":null}}"#,
    );
    node.poll_once(Duration::from_millis(5)).unwrap();
    let config = call(
        &mut node,
        &socket,
        r#"{"id":5,"method":"ConfigGet","params":{}}"#,
    );
    assert!(
        config.contains(
            r#""LastReload":{"ok":false,"message":"configuration change requires restart"}"#
        ),
        "{config}"
    );
    assert!(config.contains(r#""BandwidthKbps":192"#), "{config}");
    assert!(config.contains(r#""Share":50"#), "{config}");
    assert!(node.transit_enabled());

    // ConfigApply validates, writes the daemon-owned config file and applies live.
    let validate = call(
        &mut node,
        &socket,
        r#"{"id":10,"method":"ConfigValidate","params":{"BandwidthKbps":256,"LogLevel":"warn","Share":25,"NtpEnabled":false,"NtpIntervalHours":24,"NtpServers":[],"PersistProfiles":false,"PersistAddressbook":true,"PersistNetdbIntervalSeconds":30}}"#,
    );
    assert!(validate.contains(r#""Valid":true"#), "{validate}");
    let apply = call(
        &mut node,
        &socket,
        r#"{"id":11,"method":"ConfigApply","params":{"BandwidthKbps":256,"LogLevel":"warn","Share":25,"NtpEnabled":false,"NtpIntervalHours":24,"NtpServers":[],"PersistProfiles":false,"PersistAddressbook":true,"PersistNetdbIntervalSeconds":30}}"#,
    );
    assert!(apply.contains(r#""Accepted":true"#), "{apply}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let config = call(
        &mut node,
        &socket,
        r#"{"id":12,"method":"ConfigGet","params":{}}"#,
    );
    assert!(config.contains(r#""BandwidthKbps":256"#), "{config}");
    assert!(config.contains(r#""LogLevel":"warn""#), "{config}");
    assert!(config.contains(r#""Share":25"#), "{config}");
    assert!(config.contains(r#""PersistProfiles":false"#), "{config}");
    assert!(config.contains(r#""PersistAddressbook":true"#), "{config}");
    assert!(
        config.contains(r#""PersistNetdbIntervalSeconds":30"#),
        "{config}"
    );
    assert!(config.contains(r#""LastApplyOk":true"#), "{config}");
    assert!(
        config.contains(r#""LastApplyMessage":"configuration applied and saved""#),
        "{config}"
    );
    let saved = std::fs::read_to_string(&config_path).unwrap();
    assert!(saved.contains("bandwidth=256"), "{saved}");
    assert!(saved.contains("loglevel=warn"), "{saved}");
    assert!(saved.contains("share=25"), "{saved}");
    assert!(saved.contains("persist.profiles=false"), "{saved}");
    assert!(saved.contains("persist.addressbook=true"), "{saved}");
    assert!(saved.contains("persist.netdbinterval=30"), "{saved}");
    assert!(saved.contains("reseed.verify=true"), "{saved}");

    let reload = call(
        &mut node,
        &socket,
        r#"{"id":13,"method":"RouterManager","params":{"Reload":null}}"#,
    );
    assert!(reload.contains(r#""ReloadRequested":true"#), "{reload}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let config = call(
        &mut node,
        &socket,
        r#"{"id":14,"method":"ConfigGet","params":{}}"#,
    );
    assert!(config.contains(r#""LastReload":{"ok":true"#), "{config}");
    // Restart-required fields are saved atomically for the next restart without
    // changing the live runtime config.
    let restart_apply = call(
        &mut node,
        &socket,
        r#"{"id":15,"method":"ConfigApply","params":{"BandwidthKbps":256,"LogLevel":"warn","Share":25,"NtpEnabled":false,"NtpIntervalHours":24,"NtpServers":[],"Port":7654,"Ipv4":true,"Ipv6":true,"Nat":false,"UpnpEnabled":false,"UpnpName":"Ghosts-I2P Test","Host":"8.8.8.8","Ntcp2Enabled":true,"Ntcp2Published":true,"Ntcp2Port":14567,"Ssu2Enabled":false,"Ssu2Published":false,"Ssu2Port":14568,"AddressbookEnabled":false,"SamEnabled":true,"SamAddress":"127.0.0.2","SamPort":7657,"SamPortUdp":7658,"BobEnabled":true,"BobAddress":"127.0.0.3","BobPort":2828,"I2cpEnabled":true,"I2cpAddress":"127.0.0.4","I2cpPort":7655,"TrustEnabled":true,"TrustHidden":true,"TrustRouters":["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="],"Family":"MyFamily","TrustFamily":"FamilyA, family-b","ExploratoryOutboundLength":4,"ExploratoryOutboundQuantity":6,"ExploratoryInboundLength":3,"ExploratoryInboundQuantity":5,"HttpProxyInboundLength":2,"HttpProxyOutboundLength":4,"HttpProxyInboundQuantity":6,"HttpProxyOutboundQuantity":7,"HttpProxyProfile":2,"HttpProxyMaxWindow":256,"HttpProxyCloseIdleMs":1234,"HttpProxyNewDestOnResume":true,"SocksProxyInboundLength":2,"SocksProxyOutboundLength":3,"SocksProxyInboundQuantity":4,"SocksProxyOutboundQuantity":5,"SocksProxyProfile":2,"SocksProxyMaxWindow":128,"SocksProxyCloseIdleMs":5678,"SocksProxyNewDestOnResume":true,"SharedDestInboundLength":2,"SharedDestOutboundLength":4,"SharedDestInboundQuantity":5,"SharedDestOutboundQuantity":6,"SharedDestProfile":1,"I2pControlEnabled":true,"I2pControlAddress":"127.0.0.9","I2pControlPort":7659,"I2pControlCert":"/tmp/control.crt.pem","I2pControlKey":"/tmp/control.key.pem","CertsDir":"/tmp/ghosts-i2p-certs","I2pControlPassword":"new-control-password","HttpProxyEnabled":true,"HttpProxyAddress":"127.0.0.5","HttpProxyPort":4445,"SocksProxyEnabled":true,"SocksProxyAddress":"127.0.0.6","SocksProxyPort":4448,"HttpEnabled":true,"HttpAddress":"127.0.0.7","HttpPort":7071,"HttpAuth":true,"HttpPassword":"new-console-password","HttpUser":"console-user","HttpStrictHeaders":false,"HttpHostname":"console.local","HttpWebroot":"/console","HttpLang":"german","HttpShowTotalTcsr":true,"HttpTheme":"dark"}}"#,
    );
    assert!(
        restart_apply.contains(r#""Accepted":true"#),
        "{restart_apply}"
    );
    node.poll_once(Duration::from_millis(5)).unwrap();
    let config = call(
        &mut node,
        &socket,
        r#"{"id":16,"method":"ConfigGet","params":{}}"#,
    );
    assert!(config.contains(r#""Port":0"#), "{config}");
    assert!(config.contains(r#""TrustEnabled":false"#), "{config}");
    assert!(config.contains(r#""TrustRouters":[]"#), "{config}");
    assert!(config.contains(r#""Family":"""#), "{config}");
    assert!(config.contains(r#""TrustFamily":"""#), "{config}");
    assert!(config.contains(r#""LastApplyOk":true"#), "{config}");
    assert!(
        config.contains(r#""LastApplyMessage":"configuration saved; restart required""#),
        "{config}"
    );
    assert!(config.contains(r#""HttpPasswordSet":false"#), "{config}");
    assert!(
        config.contains(r#""I2pControlPasswordSet":true"#),
        "{config}"
    );
    assert!(config.contains(r#""Nat":true"#), "{config}");
    assert!(config.contains("\"Host\":\"\""), "{config}");
    assert!(config.contains(r#""UpnpEnabled":false"#), "{config}");
    assert!(config.contains(r#""Ssu2Port":0"#), "{config}");
    assert!(!config.contains("new-console-password"), "{config}");
    assert!(!config.contains("new-control-password"), "{config}");
    let saved = std::fs::read_to_string(&config_path).unwrap();
    assert!(saved.contains("nat=false"), "{saved}");
    assert!(saved.contains("upnp.enabled=false"), "{saved}");
    assert!(saved.contains("upnp.name=Ghosts-I2P Test"), "{saved}");
    assert!(saved.contains("host=8.8.8.8"), "{saved}");
    assert!(saved.contains("ntcp2.port=14567"), "{saved}");
    assert!(saved.contains("ssu2.enabled=false"), "{saved}");
    assert!(saved.contains("ssu2.published=false"), "{saved}");
    assert!(saved.contains("ssu2.port=14568"), "{saved}");
    assert!(saved.contains("addressbook.enabled=false"), "{saved}");
    assert!(saved.contains("sam.enabled=true"), "{saved}");
    assert!(saved.contains("sam.address=127.0.0.2"), "{saved}");
    assert!(saved.contains("sam.port=7657"), "{saved}");
    assert!(saved.contains("sam.portudp=7658"), "{saved}");
    assert!(saved.contains("bob.enabled=true"), "{saved}");
    assert!(saved.contains("bob.address=127.0.0.3"), "{saved}");
    assert!(saved.contains("bob.port=2828"), "{saved}");
    assert!(saved.contains("i2cp.enabled=true"), "{saved}");
    assert!(saved.contains("i2cp.address=127.0.0.4"), "{saved}");
    assert!(saved.contains("i2cp.port=7655"), "{saved}");
    assert!(saved.contains("port=7654"), "{saved}");
    assert!(saved.contains("ipv6=true"), "{saved}");
    assert!(saved.contains("limits.transittunnels=32"), "{saved}");
    assert!(saved.contains("notransit=false"), "{saved}");
    assert!(saved.contains("trust.enabled=true"), "{saved}");
    assert!(saved.contains("trust.hidden=true"), "{saved}");
    assert!(saved.contains("family=myfamily"), "{saved}");
    assert!(saved.contains("trust.family=familya,family-b"), "{saved}");
    for expected in [
        "exploratory.outbound.length=4",
        "exploratory.outbound.quantity=6",
        "exploratory.inbound.length=3",
        "exploratory.inbound.quantity=5",
        "httpproxy.inbound.length=2",
        "httpproxy.outbound.length=4",
        "httpproxy.inbound.quantity=6",
        "httpproxy.outbound.quantity=7",
        "httpproxy.i2p.streaming.profile=2",
        "httpproxy.i2p.streaming.maxWindowSize=256",
        "httpproxy.i2cp.closeIdleTime=1234",
        "httpproxy.i2cp.newDestOnResume=true",
        "socksproxy.inbound.length=2",
        "socksproxy.outbound.length=3",
        "socksproxy.inbound.quantity=4",
        "socksproxy.outbound.quantity=5",
        "socksproxy.i2p.streaming.profile=2",
        "socksproxy.i2p.streaming.maxWindowSize=128",
        "socksproxy.i2cp.closeIdleTime=5678",
        "socksproxy.i2cp.newDestOnResume=true",
        "shareddest.inbound.length=2",
        "shareddest.outbound.length=4",
        "shareddest.inbound.quantity=5",
        "shareddest.outbound.quantity=6",
        "shareddest.i2p.streaming.profile=1",
        "i2pcontrol.enabled=true",
        "i2pcontrol.address=127.0.0.9",
        "i2pcontrol.port=7659",
        "i2pcontrol.password=new-control-password",
        "i2pcontrol.cert=/tmp/control.crt.pem",
        "i2pcontrol.key=/tmp/control.key.pem",
        "certsdir=/tmp/ghosts-i2p-certs",
        "httpproxy.enabled=true",
        "httpproxy.address=127.0.0.5",
        "httpproxy.port=4445",
        "socksproxy.enabled=true",
        "socksproxy.address=127.0.0.6",
        "socksproxy.port=4448",
        "http.enabled=true",
        "http.address=127.0.0.7",
        "http.port=7071",
        "http.auth=true",
        "http.pass=new-console-password",
        "http.user=console-user",
        "http.strictheaders=false",
        "http.hostname=console.local",
        "http.webroot=/console",
        "http.lang=german",
        "http.showTotalTCSR=true",
        "http.theme=dark",
    ] {
        assert!(saved.contains(expected), "missing {expected} in {saved}");
    }
    assert!(config.contains(r#""TrustHidden":false"#), "{config}");
    assert!(config.contains(r#""I2pControlEnabled":false"#), "{config}");
    assert!(
        config.contains(r#""I2pControlAddress":"127.0.0.1""#),
        "{config}"
    );
    assert!(config.contains(r#""CertsDir":"""#), "{config}");
    assert!(
        config.contains(r#""HttpProxyAddress":"127.0.0.1""#),
        "{config}"
    );
    assert!(config.contains(r#""SocksProxyPort":14447"#), "{config}");
    assert!(config.contains(r#""HttpAddress":"127.0.0.1""#), "{config}");
    assert!(config.contains(r#""HttpTheme":"light""#), "{config}");
    assert!(
        config.contains(r#""ExploratoryOutboundLength":2"#),
        "{config}"
    );
    assert!(config.contains(r#""HttpProxyInboundLength":3"#), "{config}");
    assert!(
        config.contains(r#""SocksProxyOutboundQuantity":5"#),
        "{config}"
    );
    assert!(config.contains(r#""SharedDestProfile":2"#), "{config}");
    assert!(
        saved.contains("trust.routers=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="),
        "{saved}"
    );
    node.shutdown();
}

#[test]
fn live_node_handles_control_restart_request() {
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
    };
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "restart", 2);
    let socket = tmp.path().join("restart-control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    node.attach_control_socket(listener).unwrap();
    let mut client = UnixStream::connect(&socket).unwrap();
    client.set_nonblocking(true).unwrap();
    client
        .write_all(b"{\"id\":1,\"method\":\"RouterManager\",\"params\":{\"Restart\":null}}\n")
        .unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let mut response = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        node.poll_once(Duration::from_millis(5)).unwrap();
        let mut chunk = [0u8; 2048];
        match client.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => response.extend_from_slice(&chunk[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("restart control read failed: {error}"),
        }
        assert!(Instant::now() < deadline, "restart control timed out");
    }
    let text = String::from_utf8(response).unwrap();
    assert!(text.contains(r#""error":null"#), "{text}");
    assert!(node.restart_requested());
    assert!(!node.shutdown_requested());
    node.shutdown();
}

#[test]
fn live_node_snapshot_reports_full_service_listener_details() {
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
    };
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "services", 2);
    let local = node.create_local_destination().unwrap();
    let socks = node
        .enable_socks_proxy(SocketAddr::from(([127, 0, 0, 1], 0)), local)
        .unwrap();
    let sam_udp = node
        .enable_sam_udp(SocketAddr::from(([127, 0, 0, 1], 0)), local)
        .unwrap();
    let target = Hash32::from_bytes([7; 32]);
    let tcp_client = node
        .enable_tcp_client_forwarder(
            "client",
            SocketAddr::from(([127, 0, 0, 1], 0)),
            local,
            target,
            8080,
        )
        .unwrap();
    let tcp_server = node
        .enable_tcp_server_forwarder(
            "server",
            SocketAddr::from(([127, 0, 0, 1], 9001)),
            local,
            SocketAddr::from(([127, 0, 0, 1], 9002)),
        )
        .unwrap();
    let udp = node
        .enable_udp_forwarder(SocketAddr::from(([127, 0, 0, 1], 0)), local, target, 5353)
        .unwrap();
    let socket = tmp.path().join("services-control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    node.attach_control_socket(listener).unwrap();
    let mut stream = UnixStream::connect(&socket).unwrap();
    stream
        .write_all(b"{\"id\":1,\"method\":\"StateSnapshot\",\"params\":{}}\n")
        .unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    stream.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut out = Vec::new();
    loop {
        node.poll_once(Duration::from_millis(5)).unwrap();
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => panic!("service control read failed: {error}"),
        }
        assert!(Instant::now() < deadline, "service control timed out");
    }
    let snapshot = String::from_utf8(out).unwrap();
    assert!(
        snapshot.contains(&format!(
            r#"{{"name":"SOCKS","kind":"socks","enabled":true,"listen":"{socks}""#
        )),
        "{snapshot}"
    );
    assert!(snapshot.contains(r#""acl":"local service"#), "{snapshot}");
    assert!(
        snapshot.contains(&format!(
            r#"{{"name":"client","kind":"tcp-client","enabled":true,"listen":"{tcp_client}""#
        )),
        "{snapshot}"
    );
    assert!(
        snapshot.contains(r#":8080","acl":"open","maxConnections":16"#),
        "{snapshot}"
    );
    assert!(
        snapshot.contains(&format!(
            r#"{{"name":"server","kind":"tcp-server","enabled":true,"listen":"{tcp_server}""#
        )),
        "{snapshot}"
    );
    assert!(
        snapshot.contains(r#""target":"127.0.0.1:9002","acl":"open","maxConnections":16"#),
        "{snapshot}"
    );
    assert!(
        snapshot.contains(&format!(
            r#"{{"name":"UDP forward 1","kind":"udp","enabled":true,"listen":"{udp}""#
        )),
        "{snapshot}"
    );
    assert!(snapshot.contains(r#":5353","acl":"open""#), "{snapshot}");
    assert!(
        snapshot.contains(&format!(
            r#"{{"name":"SAM UDP","kind":"sam-udp","enabled":true,"listen":"{sam_udp}""#
        )),
        "{snapshot}"
    );
    node.shutdown();
}

fn live_ssu2_node(tmp: &Fixture, name: &str, public_last: u8) -> LiveNode {
    let config = RouterConfig {
        network_id: 2,
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), name).unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ssu2_listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            ssu2_advertised: Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(8, 8, 4, public_last)),
                0,
            )),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap()
}

fn connect_pair_ssu2(
    a: &mut LiveNode,
    b: &mut LiveNode,
    b_id: ghosts_i2p_core::wire::RouterHash,
    a_id: ghosts_i2p_core::wire::RouterHash,
) {
    let b_addr = b.ssu2_listener_addr().unwrap();
    a.connect_ssu2(b.descriptor().to_vec(), b_addr).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id) {
            break;
        }
        assert!(Instant::now() < deadline, "SSU2 pair handshake timed out");
    }
}

struct MockSocks5UdpProxy {
    tcp_addr: SocketAddr,
    accepted: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl MockSocks5UdpProxy {
    fn start() -> Self {
        use std::{
            io::{Read, Write},
            net::{TcpListener, UdpSocket},
            sync::{
                Arc,
                atomic::{AtomicBool, AtomicUsize, Ordering},
            },
            thread,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_nonblocking(true).unwrap();
        let relay_addr = udp.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let accepted = Arc::new(AtomicUsize::new(0));

        let tcp_stop = Arc::clone(&stop);
        let tcp_accepted = Arc::clone(&accepted);
        let tcp_thread = thread::spawn(move || {
            while !tcp_stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        tcp_accepted.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
                        let read_exact =
                            |stream: &mut std::net::TcpStream, buffer: &mut [u8]| -> bool {
                                let mut offset = 0;
                                while offset < buffer.len() {
                                    if tcp_stop.load(Ordering::SeqCst) {
                                        return false;
                                    }
                                    match stream.read(&mut buffer[offset..]) {
                                        Ok(0) => return false,
                                        Ok(n) => offset += n,
                                        Err(error)
                                            if matches!(
                                                error.kind(),
                                                std::io::ErrorKind::WouldBlock
                                                    | std::io::ErrorKind::TimedOut
                                                    | std::io::ErrorKind::Interrupted
                                            ) => {}
                                        Err(_) => return false,
                                    }
                                }
                                true
                            };
                        let mut greeting = [0u8; 3];
                        if !read_exact(&mut stream, &mut greeting) || greeting != [5, 1, 0] {
                            continue;
                        }
                        if stream.write_all(&[5, 0]).is_err() {
                            continue;
                        }
                        let mut request = [0u8; 10];
                        if !read_exact(&mut stream, &mut request)
                            || request != [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]
                        {
                            continue;
                        }
                        let port = relay_addr.port().to_be_bytes();
                        let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
                        reply.extend_from_slice(&port);
                        if stream.write_all(&reply).is_err() {
                            continue;
                        }
                        let mut byte = [0u8; 1];
                        while !tcp_stop.load(Ordering::SeqCst) {
                            match stream.read(&mut byte) {
                                Ok(0) => break,
                                Ok(_) => {}
                                Err(error)
                                    if matches!(
                                        error.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                            | std::io::ErrorKind::Interrupted
                                    ) => {}
                                Err(_) => break,
                            }
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });

        let udp_stop = Arc::clone(&stop);
        let udp_thread = thread::spawn(move || {
            let mut client: Option<SocketAddr> = None;
            let mut buffer = [0u8; 2048];
            while !udp_stop.load(Ordering::SeqCst) {
                match udp.recv_from(&mut buffer) {
                    Ok((n, source)) => {
                        if Some(source) == client {
                            if n < 10
                                || buffer[0] != 0
                                || buffer[1] != 0
                                || buffer[2] != 0
                                || buffer[3] != 1
                            {
                                continue;
                            }
                            let target = SocketAddr::from((
                                [buffer[4], buffer[5], buffer[6], buffer[7]],
                                u16::from_be_bytes([buffer[8], buffer[9]]),
                            ));
                            let _ = udp.send_to(&buffer[10..n], target);
                        } else if let Some(client_addr) = client {
                            let mut reply = match source.ip() {
                                IpAddr::V4(ip) => {
                                    let mut reply = vec![0, 0, 0, 1];
                                    reply.extend_from_slice(&ip.octets());
                                    reply
                                }
                                IpAddr::V6(ip) => {
                                    let mut reply = vec![0, 0, 0, 4];
                                    reply.extend_from_slice(&ip.octets());
                                    reply
                                }
                            };
                            reply.extend_from_slice(&source.port().to_be_bytes());
                            reply.extend_from_slice(&buffer[..n]);
                            let _ = udp.send_to(&reply, client_addr);
                        } else if n >= 10
                            && buffer[0] == 0
                            && buffer[1] == 0
                            && buffer[2] == 0
                            && buffer[3] == 1
                        {
                            client = Some(source);
                            let target = SocketAddr::from((
                                [buffer[4], buffer[5], buffer[6], buffer[7]],
                                u16::from_be_bytes([buffer[8], buffer[9]]),
                            ));
                            let _ = udp.send_to(&buffer[10..n], target);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });
        Self {
            tcp_addr,
            accepted,
            stop,
            threads: vec![tcp_thread, udp_thread],
        }
    }
}

impl Drop for MockSocks5UdpProxy {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

#[test]
fn live_ssu2_outbound_proxy_udp_associate_and_data() {
    let tmp = Fixture::new();
    let proxy = MockSocks5UdpProxy::start();
    let config = RouterConfig {
        network_id: 2,
        ssu2_proxy: Some(format!("socks5://{}", proxy.tcp_addr)),
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "ssu2-proxy-a").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut a = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ssu2_listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
            ssu2_advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 41)), 0)),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let mut b = live_ssu2_node(&tmp, "ssu2-proxy-b", 42);
    let a_id = a.identity();
    let b_id = b.identity();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        if a.ssu2_proxy_ready() == Some(true) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "SSU2 proxy association timed out"
        );
    }
    assert!(proxy.accepted.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    assert_eq!(a.ssu2_proxy_ready(), Some(true));
    let b_addr = b.ssu2_listener_addr().unwrap();
    a.connect_ssu2(b.descriptor().to_vec(), b_addr).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "proxied SSU2 handshake timed out"
        );
    }
    a.send_data(b_id, MessageId::new(501), b"proxied ssu2")
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(b.take_received());
        if got
            .iter()
            .any(|message| message.kind == Kind::Data && message.peer == a_id)
        {
            break;
        }
        assert!(Instant::now() < deadline, "proxied SSU2 data timed out");
    }
    let message = got
        .into_iter()
        .find(|message| message.kind == Kind::Data)
        .unwrap();
    assert_eq!(message.id, MessageId::new(501));
    assert_eq!(&message.payload[4..], b"proxied ssu2");
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_ssu2_peer_test_relays_through_bob_and_reaches_alice() {
    use ghosts_i2p_transport::ssu2::reachability::ReachStatus;
    let tmp = Fixture::new();
    let mut a = live_ssu2_node(&tmp, "pt-a", 11);
    let mut b = live_ssu2_node(&tmp, "pt-b", 12);
    let mut c = live_ssu2_node(&tmp, "pt-c", 13);
    let a_id = a.identity();
    let b_id = b.identity();
    let c_id = c.identity();
    let a_desc = a.descriptor().to_vec();
    let b_desc = b.descriptor().to_vec();
    let c_desc = c.descriptor().to_vec();
    a.import_router_info(&b_desc).unwrap();
    a.import_router_info(&c_desc).unwrap();
    b.import_router_info(&a_desc).unwrap();
    b.import_router_info(&c_desc).unwrap();
    c.import_router_info(&a_desc).unwrap();
    c.import_router_info(&b_desc).unwrap();
    connect_pair_ssu2(&mut a, &mut b, b_id, a_id);
    connect_pair_ssu2(&mut b, &mut c, c_id, b_id);
    assert!(!a.established_peers().contains(&c_id));

    let nonce = a.start_ssu2_peer_test(&b_id).unwrap();
    assert_ne!(nonce, 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        if a.ssu2_reachability(false) == Some(ReachStatus::Reachable) {
            break;
        }
        assert!(Instant::now() < deadline, "SSU2 PeerTest timed out");
    }
    assert_eq!(a.ssu2_reachability(false), Some(ReachStatus::Reachable));
    assert!(b.ssu2_hole_punch_count() == 0);
    a.shutdown();
    b.shutdown();
    c.shutdown();
}

#[test]
fn live_ssu2_relay_intro_hole_punch_and_post_intro_connect() {
    let tmp = Fixture::new();
    let mut a = live_ssu2_node(&tmp, "relay-a", 21);
    let mut b = live_ssu2_node(&tmp, "relay-b", 22);
    let mut c = live_ssu2_node(&tmp, "relay-c", 23);
    let a_id = a.identity();
    let b_id = b.identity();
    let c_id = c.identity();
    let a_desc = a.descriptor().to_vec();
    let b_desc = b.descriptor().to_vec();
    let c_desc = c.descriptor().to_vec();
    a.import_router_info(&b_desc).unwrap();
    a.import_router_info(&c_desc).unwrap();
    b.import_router_info(&a_desc).unwrap();
    b.import_router_info(&c_desc).unwrap();
    c.import_router_info(&a_desc).unwrap();
    c.import_router_info(&b_desc).unwrap();
    connect_pair_ssu2(&mut a, &mut b, b_id, a_id);
    connect_pair_ssu2(&mut b, &mut c, c_id, b_id);
    assert!(!a.established_peers().contains(&c_id));

    c.request_ssu2_relay_tag(&b_id).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let tag = loop {
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        if let Some(tag) = c.ssu2_relay_tag(&b_id) {
            break tag;
        }
        assert!(Instant::now() < deadline, "SSU2 relay tag timed out");
    };
    assert_ne!(tag, 0);
    assert_eq!(b.ssu2_relay_reservations(), 1);

    let nonce = a.start_ssu2_relay(&b_id, &c_id, tag).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        let response = a.ssu2_last_relay_response();
        if response.is_some_and(|(value, code, endpoint)| {
            value == nonce && code == 0 && endpoint.is_some()
        }) && a.established_peers().contains(&c_id)
            && c.established_peers().contains(&a_id)
        {
            break;
        }
        assert!(Instant::now() < deadline, "SSU2 relay handshake timed out");
    }
    assert_eq!(
        a.ssu2_last_relay_response().map(|(_, code, _)| code),
        Some(0)
    );
    assert!(a.ssu2_hole_punch_count() >= 1);
    assert!(a.ssu2_relay_hole_punch_seen(nonce));

    // The introduced A-C session carries ordinary I2NP data after the relay.
    a.send_data(c_id, MessageId::new(901), b"relayed data")
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut got = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(c.take_received());
        if got.iter().any(|message| message.kind == Kind::Data) {
            break;
        }
        assert!(Instant::now() < deadline, "relayed data timed out");
    }
    let message = got.into_iter().find(|m| m.kind == Kind::Data).unwrap();
    assert_eq!(message.peer, a_id);
    assert_eq!(message.id, MessageId::new(901));
    assert_eq!(&message.payload[4..], b"relayed data");
    a.shutdown();
    b.shutdown();
    c.shutdown();
}

#[test]
fn live_node_loads_offline_geoip_without_blocking_routing() {
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
    };
    fn snapshot(node: &mut LiveNode, socket: &std::path::Path) -> String {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream
            .write_all(b"{\"id\":1,\"method\":\"StateSnapshot\",\"params\":{}}\n")
            .unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        stream.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut out = Vec::new();
        loop {
            node.poll_once(Duration::from_millis(5)).unwrap();
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("geoip control read failed: {error}"),
            }
            assert!(Instant::now() < deadline, "geoip control timed out");
        }
        String::from_utf8(out).unwrap()
    }
    fn call(node: &mut LiveNode, socket: &std::path::Path, request: &str) -> String {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        stream.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut out = Vec::new();
        loop {
            node.poll_once(Duration::from_millis(5)).unwrap();
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("geoip action read failed: {error}"),
            }
            assert!(Instant::now() < deadline, "geoip action timed out");
        }
        String::from_utf8(out).unwrap()
    }
    let tmp = Fixture::new();
    let dir = tmp.path().join("geoip");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("GeoLite2-Country-Locations-en.csv"),
        "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,is_in_european_union\n6252001,en,NA,North America,US,United States,0\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("GeoLite2-Country-Blocks-IPv4.csv"),
        "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider\n8.8.8.0/24,6252001,,,0,0\n",
    )
    .unwrap();
    let make = |name: &str, geoip_dir: Option<std::path::PathBuf>| -> LiveNode {
        let config = RouterConfig {
            network_id: 2,
            ..test_config()
        };
        let router = ghosts_i2p::router::Router::initialize(
            DataDir::create(tmp.path(), name).unwrap(),
            &config,
            SystemClock::default().wall().unwrap(),
        )
        .unwrap();
        LiveNode::new(
            router,
            &config,
            LiveSettings {
                listen: SocketAddr::from(([127, 0, 0, 1], 0)),
                advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
                geoip_dir,
                ..LiveSettings::default()
            },
            None,
        )
        .unwrap()
    };
    let mut loaded = make("geoip-loaded", Some(dir.clone()));
    let socket = tmp.path().join("geoip-loaded.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    loaded.attach_control_socket(listener).unwrap();
    let text = snapshot(&mut loaded, &socket);
    assert!(
        text.contains(r#""GeoIP":{"Configured":true,"Loaded":true,"Prefixes":1,"Countries":1"#),
        "{text}"
    );
    loaded.shutdown();

    let mut missing = make("geoip-missing", Some(tmp.path().join("missing")));
    let socket = tmp.path().join("geoip-missing.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    missing.attach_control_socket(listener).unwrap();
    let text = snapshot(&mut missing, &socket);
    assert!(
        text.contains(r#""GeoIP":{"Configured":true,"Loaded":false"#),
        "{text}"
    );
    assert!(text.contains("Offline GeoIP dataset unavailable"), "{text}");
    missing.shutdown();

    let mut runtime = make("geoip-runtime", None);
    let socket = tmp.path().join("geoip-runtime.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    runtime.attach_control_socket(listener).unwrap();
    let text = snapshot(&mut runtime, &socket);
    assert!(
        text.contains(r#""GeoIP":{"Configured":true,"Loaded":true"#),
        "{text}"
    );
    assert!(
        text.contains(r#""Message":"Bundled offline GeoIP dataset loaded (DB-IP Lite"#),
        "{text}"
    );
    assert!(text.contains(r#""Countries":250"#), "{text}");
    let clear = call(
        &mut runtime,
        &socket,
        r#"{"id":1,"method":"GeoIp","params":{"Action":"clear"}}"#,
    );
    assert!(clear.contains(r#""Accepted":true"#), "{clear}");
    runtime.poll_once(Duration::from_millis(5)).unwrap();
    let text = snapshot(&mut runtime, &socket);
    assert!(text.contains(r#""GeoIP":{"Configured":false"#), "{text}");
    assert!(text.contains("Offline GeoIP not configured"), "{text}");
    let load = format!(
        r#"{{"id":2,"method":"GeoIp","params":{{"Action":"load","Path":"{}"}}}}"#,
        dir.to_str().unwrap()
    );
    let result = call(&mut runtime, &socket, &load);
    assert!(result.contains(r#""Accepted":true"#), "{result}");
    runtime.poll_once(Duration::from_millis(5)).unwrap();
    let text = snapshot(&mut runtime, &socket);
    assert!(
        text.contains(r#""GeoIP":{"Configured":true,"Loaded":true,"Prefixes":1,"Countries":1"#),
        "{text}"
    );
    assert!(text.contains("Offline GeoIP dataset loaded"), "{text}");
    let relative = call(
        &mut runtime,
        &socket,
        r#"{"id":3,"method":"GeoIp","params":{"Action":"load","Path":"relative"}}"#,
    );
    assert!(relative.contains("Invalid Path"), "{relative}");
    let clear = call(
        &mut runtime,
        &socket,
        r#"{"id":4,"method":"GeoIp","params":{"Action":"clear"}}"#,
    );
    assert!(clear.contains(r#""Accepted":true"#), "{clear}");
    runtime.poll_once(Duration::from_millis(5)).unwrap();
    let text = snapshot(&mut runtime, &socket);
    assert!(text.contains(r#""GeoIP":{"Configured":false"#), "{text}");
    assert!(text.contains("Offline GeoIP not configured"), "{text}");
    runtime.shutdown();
}

#[test]
fn live_node_adds_and_removes_client_services_via_control() {
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
    };
    fn call(node: &mut LiveNode, socket: &std::path::Path, request: &str) -> String {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        stream.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut out = Vec::new();
        loop {
            node.poll_once(Duration::from_millis(5)).unwrap();
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("service action read failed: {error}"),
            }
            assert!(Instant::now() < deadline, "service action timed out");
        }
        String::from_utf8(out).unwrap()
    }
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "service-actions", 2);
    let socket = tmp.path().join("service-actions.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    node.attach_control_socket(listener).unwrap();
    let add = call(
        &mut node,
        &socket,
        r#"{"id":1,"method":"ClientServices","params":{"Action":"add","Kind":"socks","Listen":"127.0.0.1:0"}}"#,
    );
    assert!(add.contains(r#""Accepted":true"#), "{add}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":2,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(
        snapshot.contains(r#""name":"SOCKS","kind":"socks","enabled":true"#),
        "{snapshot}"
    );
    let local_destination = snapshot
        .split_once(r#""name":"SOCKS","kind":"socks","enabled":true"#)
        .and_then(|(_, rest)| rest.split_once(r#""localDestination":""#))
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(value, _)| value.to_owned())
        .expect("SOCKS local destination");
    let add_tcp_request = format!(
        r#"{{"id":4,"method":"ClientServices","params":{{"Action":"add","Kind":"tcp-server","Name":"web","Listen":"127.0.0.1:19001","Target":"127.0.0.1","TargetPort":9000,"MaxConnections":24,"AllowedPeers":["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="],"LocalDestination":"{local_destination}"}}}}"#
    );
    let add_tcp = call(&mut node, &socket, &add_tcp_request);
    assert!(add_tcp.contains(r#""Accepted":true"#), "{add_tcp}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":5,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(
        snapshot.contains(r#""name":"web","kind":"tcp-server","enabled":true"#),
        "{snapshot}"
    );
    assert!(snapshot.contains(r#""maxConnections":24"#), "{snapshot}");
    assert!(snapshot.contains(r#""acl":"allowlist:1""#), "{snapshot}");
    assert!(
        snapshot.contains(r#""allowedPeers":["AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="]"#),
        "{snapshot}"
    );
    assert!(
        snapshot.contains(&format!(r#""localDestination":"{local_destination}""#)),
        "{snapshot}"
    );

    // Stopping keeps the service in the snapshot as disabled; starting restores it.
    let stop = call(
        &mut node,
        &socket,
        r#"{"id":10,"method":"ClientServices","params":{"Action":"stop","Kind":"tcp-server","Name":"web"}}"#,
    );
    assert!(stop.contains(r#""Accepted":true"#), "{stop}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":11,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(
        snapshot.contains(r#""name":"web","kind":"tcp-server","enabled":false"#),
        "{snapshot}"
    );
    let start = call(
        &mut node,
        &socket,
        r#"{"id":12,"method":"ClientServices","params":{"Action":"start","Kind":"tcp-server","Name":"web"}}"#,
    );
    assert!(start.contains(r#""Accepted":true"#), "{start}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let update = call(
        &mut node,
        &socket,
        r#"{"id":13,"method":"ClientServices","params":{"Action":"update","Kind":"tcp-server","Name":"web","Listen":"127.0.0.1:19002","Target":"127.0.0.1","TargetPort":9002,"MaxConnections":12,"AllowedPeers":[]}}"#,
    );
    assert!(update.contains(r#""Accepted":true"#), "{update}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":14,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(
        snapshot.contains(r#""name":"web","kind":"tcp-server","enabled":true"#),
        "{snapshot}"
    );
    assert!(
        snapshot.contains(r#""target":"127.0.0.1:9002""#),
        "{snapshot}"
    );
    assert!(snapshot.contains(r#""maxConnections":12"#), "{snapshot}");
    assert!(snapshot.contains(r#""acl":"open""#), "{snapshot}");
    assert!(snapshot.contains(r#""allowedPeers":[]"#), "{snapshot}");

    // Fixed listeners support stop/start retention as well.
    let stop_socks = call(
        &mut node,
        &socket,
        r#"{"id":15,"method":"ClientServices","params":{"Action":"stop","Kind":"socks","Name":"SOCKS"}}"#,
    );
    assert!(stop_socks.contains(r#""Accepted":true"#), "{stop_socks}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":16,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(
        snapshot.contains(r#""name":"SOCKS","kind":"socks","enabled":false"#),
        "{snapshot}"
    );
    let start_socks = call(
        &mut node,
        &socket,
        r#"{"id":17,"method":"ClientServices","params":{"Action":"start","Kind":"socks","Name":"SOCKS"}}"#,
    );
    assert!(start_socks.contains(r#""Accepted":true"#), "{start_socks}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":18,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(
        snapshot.contains(r#""name":"SOCKS","kind":"socks","enabled":true"#),
        "{snapshot}"
    );

    let remove = call(
        &mut node,
        &socket,
        r#"{"id":6,"method":"ClientServices","params":{"Action":"remove","Kind":"socks"}}"#,
    );
    assert!(remove.contains(r#""Accepted":true"#), "{remove}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let remove_tcp = call(
        &mut node,
        &socket,
        r#"{"id":7,"method":"ClientServices","params":{"Action":"remove","Kind":"tcp-server","Name":"web"}}"#,
    );
    assert!(remove_tcp.contains(r#""Accepted":true"#), "{remove_tcp}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":8,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(!snapshot.contains(r#""name":"SOCKS""#), "{snapshot}");
    assert!(!snapshot.contains(r#""name":"web""#), "{snapshot}");
    node.shutdown();
}

#[test]
fn live_node_creates_publishes_and_removes_destinations_via_control() {
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
    };
    fn call(node: &mut LiveNode, socket: &std::path::Path, request: &str) -> String {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        stream.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut out = Vec::new();
        loop {
            node.poll_once(Duration::from_millis(5)).unwrap();
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("destination control read failed: {error}"),
            }
            assert!(Instant::now() < deadline, "destination control timed out");
        }
        String::from_utf8(out).unwrap()
    }
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "dest-actions", 2);
    let socket = tmp.path().join("dest-actions.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    node.attach_control_socket(listener).unwrap();
    assert_eq!(node.local_destination_count(), 0);
    let create = call(
        &mut node,
        &socket,
        r#"{"id":1,"method":"Destinations","params":{"Action":"create"}}"#,
    );
    assert!(create.contains(r#""Accepted":true"#), "{create}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    assert_eq!(node.local_destination_count(), 1);
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":2,"method":"StateSnapshot","params":{}}"#,
    );
    let marker = r#""DestinationList":[{"address":""#;
    let start = snapshot.find(marker).expect("destination list") + marker.len();
    let address = snapshot[start..].split('"').next().unwrap().to_owned();
    assert!(address.ends_with(".b32.i2p"), "{address}");

    let publish = call(
        &mut node,
        &socket,
        &format!(
            r#"{{"id":3,"method":"Destinations","params":{{"Action":"publish","Destination":"{address}"}}}}"#
        ),
    );
    assert!(publish.contains(r#""Accepted":true"#), "{publish}");
    node.poll_once(Duration::from_millis(5)).unwrap();

    // A destination bound to a running service cannot be removed.
    let add_socks = call(
        &mut node,
        &socket,
        r#"{"id":4,"method":"ClientServices","params":{"Action":"add","Kind":"socks","Listen":"127.0.0.1:0"}}"#,
    );
    assert!(add_socks.contains(r#""Accepted":true"#), "{add_socks}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let remove_busy = call(
        &mut node,
        &socket,
        &format!(
            r#"{{"id":5,"method":"Destinations","params":{{"Action":"remove","Destination":"{address}"}}}}"#
        ),
    );
    assert!(remove_busy.contains(r#""Accepted":true"#), "{remove_busy}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    assert_eq!(node.local_destination_count(), 1);
    let logs = call(
        &mut node,
        &socket,
        r#"{"id":6,"method":"LogsTail","params":{"Limit":8,"Level":"warn"}}"#,
    );
    assert!(logs.contains("destination is in use"), "{logs}");

    let remove_socks = call(
        &mut node,
        &socket,
        r#"{"id":7,"method":"ClientServices","params":{"Action":"remove","Kind":"socks"}}"#,
    );
    assert!(
        remove_socks.contains(r#""Accepted":true"#),
        "{remove_socks}"
    );
    node.poll_once(Duration::from_millis(5)).unwrap();
    let remove = call(
        &mut node,
        &socket,
        &format!(
            r#"{{"id":8,"method":"Destinations","params":{{"Action":"remove","Destination":"{address}"}}}}"#
        ),
    );
    assert!(remove.contains(r#""Accepted":true"#), "{remove}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    assert_eq!(node.local_destination_count(), 0);
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":9,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(snapshot.contains(r#""DestinationList":[]"#), "{snapshot}");

    // Import an explicit daemon-local destination key file and withdraw its LeaseSet.
    let keys = ghosts_i2p_protocol::identity::PrivateKeys::generate(
        ghosts_i2p_protocol::identity::KeyRole::Destination,
    )
    .unwrap();
    let mut secret =
        zeroize::Zeroizing::new([0u8; ghosts_i2p_protocol::identity::PrivateKeys::SERIALIZED_LEN]);
    keys.write_secret(&mut secret);
    let key_path = tmp.path().join("imported-destination.dat");
    std::fs::write(&key_path, &secret[..]).unwrap();
    let import = call(
        &mut node,
        &socket,
        &format!(
            r#"{{"id":19,"method":"Destinations","params":{{"Action":"import","Path":"{}"}}}}"#,
            key_path.display()
        ),
    );
    assert!(import.contains(r#""Accepted":true"#), "{import}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    assert_eq!(node.local_destination_count(), 1);
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":20,"method":"StateSnapshot","params":{}}"#,
    );
    let marker = r#""DestinationList":[{"address":""#;
    let start = snapshot.find(marker).expect("imported destination") + marker.len();
    let imported = snapshot[start..].split('"').next().unwrap().to_owned();
    assert!(imported.ends_with(".b32.i2p"), "{imported}");
    let withdraw = call(
        &mut node,
        &socket,
        &format!(
            r#"{{"id":21,"method":"Destinations","params":{{"Action":"withdraw","Destination":"{imported}"}}}}"#
        ),
    );
    assert!(withdraw.contains(r#""Accepted":true"#), "{withdraw}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let duplicate = call(
        &mut node,
        &socket,
        &format!(
            r#"{{"id":22,"method":"Destinations","params":{{"Action":"import","Path":"{}"}}}}"#,
            key_path.display()
        ),
    );
    assert!(duplicate.contains(r#""Accepted":true"#), "{duplicate}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    assert_eq!(node.local_destination_count(), 1);
    let logs = call(
        &mut node,
        &socket,
        r#"{"id":23,"method":"LogsTail","params":{"Limit":8,"Level":"warn"}}"#,
    );
    assert!(logs.contains("destination already exists"), "{logs}");
    let _ = node.create_transient_local_destination().unwrap();
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":24,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(snapshot.contains(r#""transient":false"#), "{snapshot}");
    assert!(snapshot.contains(r#""transient":true"#), "{snapshot}");
    node.shutdown();
}

#[test]
fn live_peer_details_and_disconnect_actions_via_control() {
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
    };
    fn call(node: &mut LiveNode, socket: &std::path::Path, request: &str) -> String {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        stream.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut out = Vec::new();
        loop {
            node.poll_once(Duration::from_millis(5)).unwrap();
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("peer control read failed: {error}"),
            }
            assert!(Instant::now() < deadline, "peer control call timed out");
        }
        String::from_utf8(out).unwrap()
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    let tmp = Fixture::new();
    let mut a = live_node(&tmp, "peer-a", 2);
    let mut b = live_node(&tmp, "peer-b", 2);
    let b_id = b.identity();
    let socket = tmp.path().join("peer-actions.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    a.attach_control_socket(listener).unwrap();
    a.connect(b.descriptor().to_vec(), b.listener_addr())
        .unwrap();
    drive(&mut a, &mut b, Duration::from_secs(5), |a, b| {
        a.established_peers().contains(&b_id) && b.established_peers().contains(&a.identity())
    });
    let snapshot = call(
        &mut a,
        &socket,
        r#"{"id":1,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(
        snapshot.contains(r#""PeerList":[{"router":""#),
        "{snapshot}"
    );
    assert!(snapshot.contains(r#""caps":"LR""#), "{snapshot}");
    assert!(snapshot.contains(r#""version":"0.9.71""#), "{snapshot}");
    assert!(snapshot.contains(r#""addresses":1"#), "{snapshot}");
    let router = hex(b_id.as_bytes());
    let disconnect = call(
        &mut a,
        &socket,
        &format!(
            r#"{{"id":2,"method":"Peers","params":{{"Action":"disconnect","Router":"{router}"}}}}"#
        ),
    );
    assert!(disconnect.contains(r#""Accepted":true"#), "{disconnect}");
    a.poll_once(Duration::from_millis(5)).unwrap();
    assert!(!a.established_peers().contains(&b_id));
    let snapshot = call(
        &mut a,
        &socket,
        r#"{"id":3,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(snapshot.contains(r#""PeerList":[]"#), "{snapshot}");
    let missing = call(
        &mut a,
        &socket,
        &format!(
            r#"{{"id":4,"method":"Peers","params":{{"Action":"connect","Router":"{}"}}}}"#,
            "11".repeat(32)
        ),
    );
    assert!(missing.contains(r#""Accepted":true"#), "{missing}");
    a.poll_once(Duration::from_millis(5)).unwrap();
    let logs = call(
        &mut a,
        &socket,
        r#"{"id":5,"method":"LogsTail","params":{"Limit":8,"Level":"warn"}}"#,
    );
    assert!(logs.contains("RouterInfo is not in NetDb"), "{logs}");
    let bad = call(
        &mut a,
        &socket,
        r#"{"id":6,"method":"Peers","params":{"Action":"disconnect","Router":"bad"}}"#,
    );
    assert!(bad.contains("Invalid Router"), "{bad}");
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_lookup_actions_log_and_validate_via_control() {
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
    };
    fn call(node: &mut LiveNode, socket: &std::path::Path, request: &str) -> String {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        stream.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut out = Vec::new();
        loop {
            node.poll_once(Duration::from_millis(5)).unwrap();
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("lookup control read failed: {error}"),
            }
            assert!(Instant::now() < deadline, "lookup control call timed out");
        }
        String::from_utf8(out).unwrap()
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "lookup-actions", 2);
    let socket = tmp.path().join("lookup-actions.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    node.attach_control_socket(listener).unwrap();
    let local = hex(node.identity().as_bytes());
    let accepted = call(
        &mut node,
        &socket,
        &format!(r#"{{"id":1,"method":"Lookup","params":{{"Kind":"router","Key":"{local}"}}}}"#),
    );
    assert!(accepted.contains(r#""Accepted":true"#), "{accepted}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let results = node.take_lookup_results();
    assert!(results.contains(&(node.identity(), true)), "{results:?}");
    let missing = call(
        &mut node,
        &socket,
        &format!(
            r#"{{"id":3,"method":"Lookup","params":{{"Kind":"leaseset","Key":"{}"}}}}"#,
            "22".repeat(32)
        ),
    );
    assert!(missing.contains(r#""Accepted":true"#), "{missing}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let logs = call(
        &mut node,
        &socket,
        r#"{"id":4,"method":"LogsTail","params":{"Limit":8,"Level":"warn"}}"#,
    );
    assert!(logs.contains("LeaseSet lookup failed"), "{logs}");
    let invalid = call(
        &mut node,
        &socket,
        r#"{"id":5,"method":"Lookup","params":{"Kind":"router","Key":"bad"}}"#,
    );
    assert!(invalid.contains("Invalid Key"), "{invalid}");
    node.shutdown();
}

#[test]
fn live_reseed_action_uses_bundled_trust_and_rejects_bad_su3() {
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
    };
    fn call(node: &mut LiveNode, socket: &std::path::Path, request: &str) -> String {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        stream.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut out = Vec::new();
        loop {
            node.poll_once(Duration::from_millis(5)).unwrap();
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("reseed control read failed: {error}"),
            }
            assert!(Instant::now() < deadline, "reseed control call timed out");
        }
        String::from_utf8(out).unwrap()
    }
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "reseed-actions", 2);
    let socket = tmp.path().join("reseed-actions.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    node.attach_control_socket(listener).unwrap();
    let file = tmp.path().join("missing.su3");
    std::fs::write(&file, b"not a signed SU3").unwrap();
    let accepted = call(
        &mut node,
        &socket,
        &format!(
            r#"{{"id":1,"method":"Reseed","params":{{"Path":"{}"}}}}"#,
            file.display()
        ),
    );
    assert!(accepted.contains(r#""Accepted":true"#), "{accepted}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let logs = call(
        &mut node,
        &socket,
        r#"{"id":2,"method":"LogsTail","params":{"Limit":8,"Level":"warn"}}"#,
    );
    assert!(logs.contains("reseed import failed"), "{logs}");
    node.shutdown();
}

#[test]
fn live_leaseset_tunnel_publication_reaches_floodfill_router_target() {
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(
        &tmp,
        "pub-a",
        2,
        LiveSettings {
            tunnel_quantity: 1,
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut b = live_node_with_settings(
        &tmp,
        "pub-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base
        },
    );
    let a_id = a.identity();
    let b_id = b.identity();
    connect_pair(&mut a, &mut b, b_id, a_id);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.tunnel_active() == 1
            && a.inbound_tunnel_count() == 1
            && b.established_peers().contains(&a_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "publication tunnel setup did not finish"
        );
    }
    let destination = a.create_local_destination().unwrap();
    assert_eq!(
        a.publish_local_leaseset_via_tunnel(destination, &[b_id])
            .unwrap(),
        1
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let leaseset = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if let Some(raw) = b.get_leaseset(destination).unwrap() {
            break raw;
        }
        assert!(
            Instant::now() < deadline,
            "tunneled LeaseSet publication did not reach router target"
        );
    };
    let parsed = ghosts_i2p_protocol::lease_set::LeaseSet::parse(
        ghosts_i2p_protocol::lease_set::STANDARD,
        &leaseset,
    )
    .unwrap();
    assert_eq!(
        parsed.identity().ident_hash().as_bytes(),
        destination.as_bytes()
    );
    assert!(!parsed.leases().is_empty());

    assert_eq!(
        a.withdraw_local_leaseset_via_tunnel(destination, &[b_id])
            .unwrap(),
        1
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if b.get_leaseset(destination).unwrap().is_none() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "tunneled LeaseSet withdrawal did not reach router target"
        );
    }
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_periodic_leaseset_publication_refreshes_to_connected_peer() {
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(
        &tmp,
        "periodic-a",
        2,
        LiveSettings {
            tunnel_quantity: 1,
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            lease_set_publish_interval: Duration::from_millis(50),
            ..base.clone()
        },
    );
    let mut b = live_node_with_settings(
        &tmp,
        "periodic-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base
        },
    );
    let a_id = a.identity();
    let b_id = b.identity();
    connect_pair(&mut a, &mut b, b_id, a_id);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.tunnel_active() == 1
            && a.inbound_tunnel_count() == 1
            && b.established_peers().contains(&a_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "periodic publication tunnel setup did not finish"
        );
    }
    let destination = a.create_local_destination().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if b.get_leaseset(destination).unwrap().is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "periodic LeaseSet publication was not delivered"
        );
    }
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_encrypted_leaseset_publication_and_psk_lookup() {
    use ghosts_i2p_crypto::{blinding::date_string, modern::x25519::X25519Private};
    use ghosts_i2p_protocol::lease_set::{ClientSecret, EncryptedLeaseSet, LeaseSet, STANDARD};
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(
        &tmp,
        "enc-a",
        2,
        LiveSettings {
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut x = live_node_with_settings(
        &tmp,
        "enc-x",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut b = live_node_with_settings(
        &tmp,
        "enc-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 0)),
            ..base
        },
    );
    let a_id = a.identity();
    let b_id = b.identity();
    let x_id = x.identity();
    connect_pair(&mut a, &mut x, x_id, a_id);
    connect_pair(&mut b, &mut x, x_id, b_id);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.inbound_tunnel_count() == 1
            && x.established_peers().contains(&a_id)
            && x.established_peers().contains(&b_id)
            && b.established_peers().contains(&x_id)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "encrypted LeaseSet tunnel setup timed out"
        );
    }
    let da = a.create_local_destination().unwrap();
    let db = b.create_local_destination().unwrap();
    const PSK_B64: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    let psk = [1u8; 32];
    let policy = ghosts_i2p_core::config::DestinationOptions::parse(
        &format!(
            "i2cp.leaseSetType=5\ni2cp.leaseSetAuthType=2\ni2cp.leaseSetClient.psk=client:{PSK_B64}\ninbound.nickname=encrypted-gate"
        ),
        ghosts_i2p_core::config::ParseLimits::default(),
        false,
    )
    .unwrap();
    assert_eq!(policy.require_runtime_support(), Ok(()));
    a.set_stream_policy(da, policy);
    assert_eq!(
        a.local_destination_nickname(da).as_deref(),
        Some("encrypted-gate")
    );
    let wall = SystemClock::default().wall().unwrap();
    let body = a.build_local_leaseset(da).unwrap();
    let outer = EncryptedLeaseSet::parse(&body).unwrap();
    outer.verify_outer(wall, Duration::ZERO).unwrap();
    let blinded = a.local_destination_blinding_key(da).unwrap();
    let decrypted = outer
        .decrypt(
            &blinded,
            Some(&ClientSecret::psk(psk)),
            wall,
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(decrypted.store_type, STANDARD);
    let inner = LeaseSet::parse(STANDARD, &decrypted.body).unwrap();
    assert_eq!(inner.identity().ident_hash().as_bytes(), da.as_bytes());
    assert!(!inner.leases().is_empty());
    assert!(
        outer
            .decrypt(
                &blinded,
                Some(&ClientSecret::psk([2u8; 32])),
                wall,
                Duration::ZERO
            )
            .is_err()
    );
    // DH client authorization builds and decrypts with the matching private key.
    let da_dh = a.create_local_destination().unwrap();
    let client = X25519Private::from_bytes(&[7u8; 32]);
    let mut encoded_key = [0u8; 64];
    let written = ghosts_i2p_core::encoding::base64_encode(
        client.public_key().as_bytes(),
        &mut encoded_key,
        ghosts_i2p_core::encoding::Limits {
            input: 32,
            output: 64,
        },
    )
    .unwrap();
    let dh_text = format!(
        "i2cp.leaseSetType=5\ni2cp.leaseSetAuthType=1\ni2cp.leaseSetClient.dh=client:{}",
        std::str::from_utf8(&encoded_key[..written]).unwrap()
    );
    let dh_policy = ghosts_i2p_core::config::DestinationOptions::parse(
        &dh_text,
        ghosts_i2p_core::config::ParseLimits::default(),
        false,
    )
    .unwrap();
    a.set_stream_policy(da_dh, dh_policy);
    let wall = SystemClock::default().wall().unwrap();
    let dh_body = a.build_local_leaseset(da_dh).unwrap();
    let dh_outer = EncryptedLeaseSet::parse(&dh_body).unwrap();
    let dh_blinded = a.local_destination_blinding_key(da_dh).unwrap();
    let dh_decrypted = dh_outer
        .decrypt(
            &dh_blinded,
            Some(&ClientSecret::dh(client.to_bytes())),
            wall,
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(
        LeaseSet::parse(STANDARD, &dh_decrypted.body)
            .unwrap()
            .identity()
            .ident_hash()
            .as_bytes(),
        da_dh.as_bytes()
    );
    // Publish A's encrypted LeaseSet via X, then fetch/decrypt it from B.
    assert_eq!(a.publish_local_leaseset(da, &[x_id]).unwrap(), 1);
    let date = date_string(wall.seconds());
    let store_key = ghosts_i2p_core::wire::Hash32::from_bytes(blinded.store_hash(&date).unwrap());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.encrypted_leaseset_cached(store_key) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "encrypted LeaseSet not cached at X"
        );
    }
    let b_policy = ghosts_i2p_core::config::DestinationOptions::parse(
        &format!("i2cp.leaseSetType=5\ni2cp.leaseSetPrivKey={PSK_B64}"),
        ghosts_i2p_core::config::ParseLimits::default(),
        false,
    )
    .unwrap();
    b.set_stream_policy(db, b_policy);
    let looked_up = b.lookup_encrypted_leaseset_for(db, blinded).unwrap();
    assert_eq!(looked_up, store_key);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if b.remote_leaseset_ready(da) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "encrypted LeaseSet lookup did not decrypt"
        );
    }
    assert!(b.get_leaseset(da).unwrap().is_some());
    assert!(
        b.take_lookup_results()
            .iter()
            .any(|(hash, ok)| *ok && hash.as_bytes() == da.as_bytes())
    );
    assert_eq!(a.withdraw_local_leaseset(da, &[x_id]).unwrap(), 1);
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_destination_pools_isolate_explicit_policy_and_leases() {
    use ghosts_i2p_core::{
        config::{DestinationOptions, ParseLimits},
        encoding::{Limits, base64_encode},
    };
    use ghosts_i2p_protocol::lease_set::{LeaseSet, STANDARD};
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(&tmp, "pool-iso-a", 2, base.clone());
    let mut b = live_node_with_settings(
        &tmp,
        "pool-iso-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base.clone()
        },
    );
    let mut c = live_node_with_settings(
        &tmp,
        "pool-iso-c",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)), 0)),
            accept_transit: true,
            ..base
        },
    );
    let a_id = a.identity();
    let b_id = b.identity();
    let c_id = c.identity();
    let encode_hash = |hash: ghosts_i2p_core::wire::RouterHash| {
        let mut out = [0u8; 44];
        let written = base64_encode(
            hash.as_bytes(),
            &mut out,
            Limits {
                input: 32,
                output: 44,
            },
        )
        .unwrap();
        std::str::from_utf8(&out[..written]).unwrap().to_owned()
    };
    connect_pair(&mut a, &mut b, b_id, a_id);
    connect_pair(&mut a, &mut c, c_id, a_id);
    let da_b = a.create_local_destination().unwrap();
    let da_c = a.create_local_destination().unwrap();
    let policy = |peer: String| {
        DestinationOptions::parse(
            &format!(
                "explicitPeers={peer}\ninbound.length=1\noutbound.length=1\ninbound.quantity=1\noutbound.quantity=1"
            ),
            ParseLimits::default(),
            false,
        )
        .unwrap()
    };
    a.set_destination_policy(da_b, policy(encode_hash(b_id)))
        .unwrap();
    a.set_destination_policy(da_c, policy(encode_hash(c_id)))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        if a.destination_tunnel_active(da_b) == 1
            && a.destination_inbound_tunnel_count(da_b) == 1
            && a.destination_tunnel_active(da_c) == 1
            && a.destination_inbound_tunnel_count(da_c) == 1
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "isolated dest pools did not build: ab={} ib={} pending_b={} ac={} ic={} pending_c={} peers={:?}",
            a.destination_tunnel_active(da_b),
            a.destination_inbound_tunnel_count(da_b),
            a.destination_tunnel_pending(da_b),
            a.destination_tunnel_active(da_c),
            a.destination_inbound_tunnel_count(da_c),
            a.destination_tunnel_pending(da_c),
            a.established_peers().len(),
        );
    }
    assert_eq!(
        a.destination_inbound_lease(da_b).map(|lease| lease.0),
        Some(b_id)
    );
    assert_eq!(
        a.destination_inbound_lease(da_c).map(|lease| lease.0),
        Some(c_id)
    );
    assert_eq!(a.destination_tunnel_active(da_b), 1);
    assert_eq!(a.destination_tunnel_active(da_c), 1);
    // The exploratory router pool was disabled and service pools stay isolated.
    assert_eq!(a.tunnel_active(), 2);
    let body_b = a.build_local_leaseset(da_b).unwrap();
    let lease_b = LeaseSet::parse(STANDARD, &body_b).unwrap();
    assert_eq!(lease_b.leases().len(), 1);
    assert_eq!(lease_b.leases()[0].gateway, b_id);
    let body_c = a.build_local_leaseset(da_c).unwrap();
    let lease_c = LeaseSet::parse(STANDARD, &body_c).unwrap();
    assert_eq!(lease_c.leases().len(), 1);
    assert_eq!(lease_c.leases()[0].gateway, c_id);
    a.shutdown();
    b.shutdown();
    c.shutdown();
}

#[test]
fn live_destination_idle_stops_builds_and_resumes_with_new_identity() {
    use ghosts_i2p_core::{
        config::{DestinationOptions, ParseLimits},
        encoding::{Limits, base64_encode},
    };
    use std::{
        io::{Read, Write},
        net::TcpStream as StdTcpStream,
        sync::mpsc,
        thread,
    };
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(&tmp, "idle-a", 2, base.clone());
    let mut b = live_node_with_settings(
        &tmp,
        "idle-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base
        },
    );
    let a_id = a.identity();
    let b_id = b.identity();
    connect_pair(&mut a, &mut b, b_id, a_id);
    let mut encoded = [0u8; 44];
    let written = base64_encode(
        b_id.as_bytes(),
        &mut encoded,
        Limits {
            input: 32,
            output: 44,
        },
    )
    .unwrap();
    let b_hash = std::str::from_utf8(&encoded[..written]).unwrap();
    let destination = a.create_local_destination().unwrap();
    let options = DestinationOptions::parse(
        &format!(
            "explicitPeers={b_hash}\ninbound.length=1\noutbound.length=1\ninbound.quantity=1\noutbound.quantity=1\ninbound.nickname=idle-gate"
        ),
        ParseLimits::default(),
        false,
    )
    .unwrap();
    a.set_destination_policy(destination, options).unwrap();
    a.configure_destination_idle(destination, 40, true).unwrap();
    let socks = a
        .enable_socks_proxy(SocketAddr::from(([127, 0, 0, 1], 0)), destination)
        .unwrap();
    std::thread::sleep(Duration::from_millis(70));
    a.poll_once(Duration::from_millis(2)).unwrap();
    assert!(a.destination_tunnel_idle(destination));
    // No destination tunnels are built while idling.
    for _ in 0..60 {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
    }
    assert_eq!(a.destination_tunnel_active(destination), 0);
    assert_eq!(a.destination_tunnel_pending(destination), 0);
    assert_eq!(a.destination_inbound_tunnel_count(destination), 0);

    // A SOCKS handshake is service activity: it resumes the destination and
    // rotates its identity/bindings because newDestOnResume is enabled.
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<[u8; 2], String> {
            let mut stream = StdTcpStream::connect(socks).map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
            Ok(reply)
        })();
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let reply = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = rx.try_recv() {
            break result.unwrap();
        }
        assert!(Instant::now() < deadline, "SOCKS greeting timed out");
    };
    assert_eq!(reply, [5, 0]);
    let new_destination = a
        .resolve_local_destination_nickname("idle-gate")
        .expect("nickname migrated");
    assert_ne!(new_destination, destination);
    assert!(a.local_destination_public(destination).is_err());
    assert!(a.local_destination_public(new_destination).is_ok());
    assert_eq!(a.local_destination_count(), 1);
    assert!(!a.destination_tunnel_idle(new_destination));
    assert_eq!(a.destination_tunnel_active(destination), 0);

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.destination_tunnel_active(new_destination) == 1
            && a.destination_inbound_tunnel_count(new_destination) == 1
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "resumed destination did not rebuild tunnels"
        );
    }
    assert_eq!(
        a.destination_inbound_lease(new_destination)
            .map(|lease| lease.0),
        Some(b_id)
    );
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_destination_latency_filter_blocks_and_recovers() {
    use ghosts_i2p_core::{
        config::{DestinationOptions, ParseLimits},
        encoding::{Limits, base64_encode},
    };
    use ghosts_i2p_protocol::{
        i2np::Message,
        lease_set::{LeaseSet, STANDARD},
    };
    let tmp = Fixture::new();
    let base = LiveSettings {
        listen: SocketAddr::from(([127, 0, 0, 1], 0)),
        advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
        ..LiveSettings::default()
    };
    let mut a = live_node_with_settings(&tmp, "latency-a", 2, base.clone());
    let mut b = live_node_with_settings(
        &tmp,
        "latency-b",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            accept_transit: true,
            ..base
        },
    );
    let a_id = a.identity();
    let b_id = b.identity();
    connect_pair(&mut a, &mut b, b_id, a_id);
    let mut encoded = [0u8; 44];
    let written = base64_encode(
        b_id.as_bytes(),
        &mut encoded,
        Limits {
            input: 32,
            output: 44,
        },
    )
    .unwrap();
    let b_hash = std::str::from_utf8(&encoded[..written]).unwrap();
    let destination = a.create_local_destination().unwrap();
    let strict = DestinationOptions::parse(
        &format!(
            "explicitPeers={b_hash}\ninbound.length=1\noutbound.length=1\ninbound.quantity=1\noutbound.quantity=1\nlatency.min=600000\nlatency.max=600000"
        ),
        ParseLimits::default(),
        false,
    )
    .unwrap();
    a.set_destination_policy(destination, strict).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.destination_tunnel_active(destination) == 1
            && a.destination_inbound_tunnel_count(destination) == 1
        {
            break;
        }
        assert!(Instant::now() < deadline, "latency test tunnels missing");
    }
    // Loopback build latency is far below the strict minimum, so the filtered
    // lease and outbound selection expose no usable tunnel.
    assert!(a.destination_inbound_lease(destination).is_none());
    let empty_body = a.build_local_leaseset(destination).unwrap();
    let empty = LeaseSet::parse(STANDARD, &empty_body).unwrap();
    assert!(empty.leases().is_empty());
    let wall = SystemClock::default().wall().unwrap();
    let expires =
        ghosts_i2p_core::time::Timestamp::from_millis(wall.millis().saturating_add(60_000));
    let message = Message::new(Kind::Data, MessageId::new(31), expires, b"blocked").unwrap();
    assert!(matches!(
        a.send_via_destination_tunnel(destination, b_id, &message),
        Err(ghosts_i2p::live::LiveError::NoTunnel)
    ));
    // Removing the latency bounds makes the same live tunnels usable again.
    let relaxed = DestinationOptions::parse(
        &format!(
            "explicitPeers={b_hash}\ninbound.length=1\noutbound.length=1\ninbound.quantity=1\noutbound.quantity=1"
        ),
        ParseLimits::default(),
        false,
    )
    .unwrap();
    a.set_destination_policy(destination, relaxed).unwrap();
    assert_eq!(
        a.destination_inbound_lease(destination)
            .map(|lease| lease.0),
        Some(b_id)
    );
    let relaxed_body = a.build_local_leaseset(destination).unwrap();
    assert!(
        !LeaseSet::parse(STANDARD, &relaxed_body)
            .unwrap()
            .leases()
            .is_empty()
    );
    assert_eq!(
        a.send_via_destination_tunnel(destination, b_id, &message)
            .unwrap(),
        1
    );
    a.shutdown();
    b.shutdown();
}

#[test]
fn live_tunnel_specs_isolate_destinations_and_apply_idle_policy() {
    use ghosts_i2p_core::{
        config::{ParseLimits, parse_tunnels},
        encoding::{Limits, base64_encode},
    };
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "spec-pools", 2);
    let free_port = || {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let encoded = |byte: u8| {
        let mut out = [0u8; 44];
        let written = base64_encode(
            &[byte; 32],
            &mut out,
            Limits {
                input: 32,
                output: 44,
            },
        )
        .unwrap();
        std::str::from_utf8(&out[..written]).unwrap().to_owned()
    };
    let port_one = free_port();
    let port_two = free_port();
    let text = format!(
        "[one]\ntype=client\naddress=127.0.0.1\nport={port_one}\ndestination={}\ndestinationport=80\ninbound.length=1\noutbound.length=1\ninbound.quantity=1\noutbound.quantity=1\ninbound.nickname=svc-one\ni2cp.closeIdleTime=30\ni2cp.newDestOnResume=false\n[two]\ntype=client\naddress=127.0.0.1\nport={port_two}\ndestination={}\ndestinationport=80\ninbound.length=1\noutbound.length=1\ninbound.quantity=1\noutbound.quantity=1\ninbound.nickname=svc-two\n",
        encoded(7),
        encoded(8),
    );
    let specs = parse_tunnels(&text, ParseLimits::default()).unwrap();
    assert_eq!(node.apply_tunnel_specs(&specs).unwrap(), 2);
    assert_eq!(node.local_destination_count(), 2);
    let one = node
        .resolve_local_destination_nickname("svc-one")
        .expect("one destination");
    let two = node
        .resolve_local_destination_nickname("svc-two")
        .expect("two destination");
    assert_ne!(one, two);
    std::thread::sleep(Duration::from_millis(60));
    node.poll_once(Duration::from_millis(2)).unwrap();
    assert!(node.destination_tunnel_idle(one));
    assert!(!node.destination_tunnel_idle(two));
    // Activity resumes the original identity when newDestOnResume is false.
    assert_eq!(node.note_destination_activity(one), one);
    assert!(!node.destination_tunnel_idle(one));
    node.shutdown();
}

#[test]
fn live_floodfill_capability_activation_refresh_and_transit_coexistence() {
    use ghosts_i2p_core::config::Bandwidth;
    use ghosts_i2p_protocol::router_info::RouterInfo;
    let tmp = Fixture::new();
    let config = RouterConfig {
        network_id: 2,
        bandwidth: Bandwidth::Limited(2048),
        floodfill: true,
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "floodfill-cap").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut a = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            accept_transit: true,
            tunnel_hops: 1,
            inbound_quantity: 1,
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let mut b = live_node_with_settings(
        &tmp,
        "floodfill-client",
        2,
        LiveSettings {
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            tunnel_hops: 1,
            inbound_quantity: 1,
            accept_transit: true,
            ..LiveSettings::default()
        },
    );
    assert!(a.floodfill_enabled());
    let info = RouterInfo::parse(a.descriptor()).unwrap();
    assert_eq!(info.capabilities(), Some("PfR"));
    assert!(a.transit_enabled());
    let a_id = a.identity();
    let b_id = b.identity();
    connect_pair(&mut b, &mut a, a_id, b_id);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if b.inbound_tunnel_count() == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "transit tunnel through floodfill did not build"
        );
    }
    assert_eq!(b.inbound_lease().map(|lease| lease.0), Some(a_id));
    std::thread::sleep(Duration::from_millis(5));
    assert!(a.refresh_local_info().unwrap());
    let refreshed = RouterInfo::parse(a.descriptor()).unwrap();
    assert!(
        refreshed
            .capabilities()
            .is_some_and(|caps| caps.contains('f'))
    );
    let metrics = a.floodfill_metrics();
    assert!(metrics.enabled);
    a.shutdown();
    b.shutdown();
}

fn decode_received<'a>(received: &'a ghosts_i2p::live::ReceivedMessage) -> Option<Payload<'a>> {
    Message::new(
        received.kind,
        received.id,
        received.expires,
        &received.payload,
    )
    .ok()?
    .decode(received.expires)
    .ok()
}

#[test]
fn live_floodfill_stores_forwards_serves_and_hints_all_record_types() {
    use ghosts_i2p_crypto::modern::x25519::X25519Private;
    use ghosts_i2p_protocol::{
        i2np::StoreReply,
        identity::{KeyRole, PrivateKeys},
        lease_set::{
            AuthMethod, EncryptedLeaseSet, Lease, MetaLeaseSet, Publication, build_encrypted,
            build_standard,
        },
    };
    let tmp = Fixture::new();
    let make = |name: &str, floodfill: bool, last: u8| {
        let config = RouterConfig {
            network_id: 2,
            floodfill,
            ..test_config()
        };
        let router = ghosts_i2p::router::Router::initialize(
            DataDir::create(tmp.path(), name).unwrap(),
            &config,
            SystemClock::default().wall().unwrap(),
        )
        .unwrap();
        LiveNode::new(
            router,
            &config,
            LiveSettings {
                listen: SocketAddr::from(([127, 0, 0, 1], 0)),
                advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, last)), 0)),
                accept_transit: true,
                ..LiveSettings::default()
            },
            None,
        )
        .unwrap()
    };
    let mut a = make("ff-a", false, 8);
    let mut f = make("ff-f", true, 9);
    let mut g = make("ff-g", true, 10);
    let mut h = make("ff-h", false, 11);
    let r = make("ff-r", false, 12);
    let a_id = a.identity();
    let f_id = f.identity();
    let g_id = g.identity();
    let h_id = h.identity();
    let r_id = r.identity();
    connect_pair(&mut a, &mut f, f_id, a_id);
    connect_pair(&mut f, &mut g, g_id, f_id);
    connect_pair(&mut f, &mut h, h_id, f_id);
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let wait_ack = |node: &mut LiveNode,
                    f: &mut LiveNode,
                    g: &mut LiveNode,
                    h: &mut LiveNode,
                    token: u32|
     -> bool {
        let mut seen = false;
        for _ in 0..100 {
            node.poll_once(Duration::from_millis(2)).unwrap();
            for received in node.take_received() {
                if received.kind == Kind::DeliveryStatus
                    && matches!(
                        decode_received(&received),
                        Some(Payload::DeliveryStatus { id, .. }) if id.value() == token
                    )
                {
                    seen = true;
                }
            }
            f.poll_once(Duration::from_millis(2)).unwrap();
            g.poll_once(Duration::from_millis(2)).unwrap();
            h.poll_once(Duration::from_millis(2)).unwrap();
            if seen {
                return true;
            }
        }
        false
    };
    // RouterInfo store with reply token: F admits, acks A, forwards to G.
    let reply = StoreReply {
        token: 101,
        tunnel: None,
        gateway: a_id,
    };
    let payload = database_store(0, r.descriptor(), Some(&reply)).unwrap();
    let message =
        Message::new(Kind::DatabaseStore, MessageId::new(1101), expires, &payload).unwrap();
    a.send_i2np(f_id, &message).unwrap();
    assert!(wait_ack(&mut a, &mut f, &mut g, &mut h, 101));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        f.poll_once(Duration::from_millis(2)).unwrap();
        g.poll_once(Duration::from_millis(2)).unwrap();
        h.poll_once(Duration::from_millis(2)).unwrap();
        if g.get_router(r_id).unwrap().as_deref() == Some(r.descriptor()) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "floodfill did not forward RouterInfo"
        );
    }
    // Standard public LeaseSet store and lookup service.
    let published = ghosts_i2p_core::time::Timestamp::from_millis((wall.millis() / 1000) * 1000);
    let lease_end = ghosts_i2p_core::time::Timestamp::from_millis(published.millis() + 300_000);
    let dest = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let enc = X25519Private::from_bytes(&[5; 32]);
    let lease = Lease {
        gateway: g_id,
        tunnel: ghosts_i2p_core::wire::TunnelId::new(7),
        expires: lease_end,
    };
    let standard = build_standard(&dest, &enc, published, Publication::Public, &[lease]).unwrap();
    let dest_hash = Hash32::from_bytes(*dest.identity().ident_hash().as_bytes());
    let reply = StoreReply {
        token: 102,
        tunnel: None,
        gateway: a_id,
    };
    let payload = database_store(3, &standard, Some(&reply)).unwrap();
    let message =
        Message::new(Kind::DatabaseStore, MessageId::new(1102), expires, &payload).unwrap();
    a.send_i2np(f_id, &message).unwrap();
    assert!(wait_ack(&mut a, &mut f, &mut g, &mut h, 102));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        f.poll_once(Duration::from_millis(2)).unwrap();
        g.poll_once(Duration::from_millis(2)).unwrap();
        if g.get_leaseset(dest_hash).unwrap().as_deref() == Some(standard.as_slice()) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "floodfill did not forward LeaseSet"
        );
    }
    let lookup = Lookup {
        key: dest_hash,
        from: a_id,
        kind: LookupKind::LeaseSet,
        tunnel: None,
        excluded: vec![],
        encryption: None,
    };
    let encoded = lookup.encode().unwrap();
    let message = Message::new(
        Kind::DatabaseLookup,
        MessageId::new(1201),
        expires,
        &encoded,
    )
    .unwrap();
    let _ = a.take_received();
    a.send_i2np(f_id, &message).unwrap();
    let mut served = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        f.poll_once(Duration::from_millis(2)).unwrap();
        for received in a.take_received() {
            if received.kind == Kind::DatabaseStore
                && matches!(
                    decode_received(&received),
                    Some(Payload::Store(store)) if store.key == dest_hash
                )
            {
                served = Some(dest_hash);
            }
        }
        if served.is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "floodfill lookup service failed");
    }
    // Encrypted LeaseSet store/forward and lookup.
    let enc_dest = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let inner_enc = X25519Private::from_bytes(&[6; 32]);
    let inner = build_standard(
        &enc_dest,
        &inner_enc,
        published,
        Publication::Public,
        &[Lease {
            gateway: g_id,
            tunnel: ghosts_i2p_core::wire::TunnelId::new(7),
            expires: lease_end,
        }],
    )
    .unwrap();
    let outer = build_encrypted(
        &enc_dest,
        ghosts_i2p_protocol::lease_set::STANDARD,
        &inner,
        published,
        &AuthMethod::None,
    )
    .unwrap();
    let store_key = Hash32::from_bytes(EncryptedLeaseSet::parse(&outer).unwrap().store_hash());
    let reply = StoreReply {
        token: 103,
        tunnel: None,
        gateway: a_id,
    };
    let payload = database_store(5, &outer, Some(&reply)).unwrap();
    let message =
        Message::new(Kind::DatabaseStore, MessageId::new(1103), expires, &payload).unwrap();
    a.send_i2np(f_id, &message).unwrap();
    assert!(wait_ack(&mut a, &mut f, &mut g, &mut h, 103));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        f.poll_once(Duration::from_millis(2)).unwrap();
        g.poll_once(Duration::from_millis(2)).unwrap();
        if g.encrypted_leaseset_cached(store_key) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "floodfill did not forward encrypted LeaseSet"
        );
    }
    let lookup = Lookup {
        key: store_key,
        from: a_id,
        kind: LookupKind::LeaseSet,
        tunnel: None,
        excluded: vec![],
        encryption: None,
    };
    let encoded = lookup.encode().unwrap();
    let message = Message::new(
        Kind::DatabaseLookup,
        MessageId::new(1202),
        expires,
        &encoded,
    )
    .unwrap();
    let _ = a.take_received();
    a.send_i2np(f_id, &message).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        f.poll_once(Duration::from_millis(2)).unwrap();
        let encrypted_served = a.take_received().into_iter().any(|received| {
            received.kind == Kind::DatabaseStore
                && matches!(
                    decode_received(&received),
                    Some(Payload::Store(store))
                        if matches!(
                            store.record,
                            ghosts_i2p_protocol::i2np::StoreRecord::EncryptedLeaseSet(_)
                        ) && store.key == store_key
                )
        });
        if encrypted_served {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "floodfill encrypted LeaseSet lookup failed"
        );
    }
    // MetaLeaseSet store/forward and lookup service.
    let meta_dest = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let mut meta_body = meta_dest.identity().to_bytes();
    meta_body.extend_from_slice(&u32::try_from(published.seconds()).unwrap().to_be_bytes());
    meta_body.extend_from_slice(&300u16.to_be_bytes());
    meta_body.extend_from_slice(&0u16.to_be_bytes());
    meta_body.extend_from_slice(&0u16.to_be_bytes());
    meta_body.push(2);
    meta_body.extend_from_slice(&[0x44; 32]);
    meta_body.extend_from_slice(&[0x55; 32]);
    let mut signed = vec![7u8];
    signed.extend_from_slice(&meta_body);
    let signature = meta_dest.sign(&signed);
    meta_body.extend_from_slice(&signature);
    let meta = MetaLeaseSet::parse(&meta_body).unwrap();
    let meta_key = Hash32::from_bytes(*meta.identity().ident_hash().as_bytes());
    let reply = StoreReply {
        token: 104,
        tunnel: None,
        gateway: a_id,
    };
    let payload = database_store(7, &meta_body, Some(&reply)).unwrap();
    let message =
        Message::new(Kind::DatabaseStore, MessageId::new(1104), expires, &payload).unwrap();
    let before = g.floodfill_metrics().stored_leases;
    a.send_i2np(f_id, &message).unwrap();
    assert!(wait_ack(&mut a, &mut f, &mut g, &mut h, 104));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        f.poll_once(Duration::from_millis(2)).unwrap();
        g.poll_once(Duration::from_millis(2)).unwrap();
        if g.floodfill_metrics().stored_leases > before {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "floodfill did not forward MetaLeaseSet"
        );
    }
    let lookup = Lookup {
        key: meta_key,
        from: a_id,
        kind: LookupKind::LeaseSet,
        tunnel: None,
        excluded: vec![],
        encryption: None,
    };
    let encoded = lookup.encode().unwrap();
    let message = Message::new(
        Kind::DatabaseLookup,
        MessageId::new(1203),
        expires,
        &encoded,
    )
    .unwrap();
    let _ = a.take_received();
    a.send_i2np(f_id, &message).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        f.poll_once(Duration::from_millis(2)).unwrap();
        let meta_served = a.take_received().into_iter().any(|received| {
            received.kind == Kind::DatabaseStore
                && matches!(
                    decode_received(&received),
                    Some(Payload::Store(store))
                        if matches!(
                            store.record,
                            ghosts_i2p_protocol::i2np::StoreRecord::MetaLeaseSet(_)
                        ) && store.key == meta_key
                )
        });
        if meta_served {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "floodfill MetaLeaseSet lookup failed"
        );
    }
    // Exploratory hints return non-floodfills; misses return closest floodfills.
    let exploratory = Lookup {
        key: Hash32::from_bytes([0xaa; 32]),
        from: a_id,
        kind: LookupKind::Exploratory,
        tunnel: None,
        excluded: vec![],
        encryption: None,
    };
    let encoded = exploratory.encode().unwrap();
    let message = Message::new(
        Kind::DatabaseLookup,
        MessageId::new(1204),
        expires,
        &encoded,
    )
    .unwrap();
    let _ = a.take_received();
    a.send_i2np(f_id, &message).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        f.poll_once(Duration::from_millis(2)).unwrap();
        let hints = a.take_received().into_iter().find_map(|received| {
            if received.kind != Kind::DatabaseSearchReply {
                return None;
            }
            match decode_received(&received) {
                Some(Payload::SearchReply(reply)) if reply.key == exploratory.key => {
                    Some(reply.routers)
                }
                _ => None,
            }
        });
        if let Some(hints) = hints {
            assert!(hints.contains(&h_id), "exploratory hints {hints:?}");
            assert!(!hints.contains(&g_id), "floodfill in exploratory hints");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "floodfill exploratory hints missing"
        );
    }
    let miss = Lookup {
        key: Hash32::from_bytes([0xbb; 32]),
        from: a_id,
        kind: LookupKind::RouterInfo,
        tunnel: None,
        excluded: vec![],
        encryption: None,
    };
    let encoded = miss.encode().unwrap();
    let message = Message::new(
        Kind::DatabaseLookup,
        MessageId::new(1205),
        expires,
        &encoded,
    )
    .unwrap();
    let _ = a.take_received();
    a.send_i2np(f_id, &message).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        f.poll_once(Duration::from_millis(2)).unwrap();
        let hints = a.take_received().into_iter().find_map(|received| {
            if received.kind != Kind::DatabaseSearchReply {
                return None;
            }
            match decode_received(&received) {
                Some(Payload::SearchReply(reply)) if reply.key == miss.key => Some(reply.routers),
                _ => None,
            }
        });
        if let Some(hints) = hints {
            assert!(hints.contains(&g_id), "miss hints {hints:?}");
            assert!(!hints.contains(&h_id), "non-floodfill in floodfill hints");
            break;
        }
        assert!(Instant::now() < deadline, "floodfill miss hints missing");
    }
    let metrics = f.floodfill_metrics();
    assert!(metrics.stores_received >= 4);
    assert!(metrics.stores_accepted >= 4);
    assert!(metrics.stores_forwarded >= 4);
    assert!(metrics.lookups_served >= 3);
    assert!(metrics.lookup_hints >= 1);
    assert!(metrics.stored_leases >= 2);
    a.shutdown();
    f.shutdown();
    g.shutdown();
    h.shutdown();
    r.shutdown();
}

fn write_family_fixture(
    certs_root: &std::path::Path,
    name: &str,
) -> (
    ghosts_i2p_netdb::family::FamilySigner,
    ghosts_i2p_netdb::family::FamilySigner,
) {
    let signer = ghosts_i2p_netdb::family::FamilySigner::generate().unwrap();
    let now = SystemClock::default().wall().unwrap().seconds();
    let cert = signer
        .create_certificate_pem(name, now.saturating_sub(60), now + 3600)
        .unwrap();
    std::fs::create_dir_all(certs_root.join("family")).unwrap();
    std::fs::write(certs_root.join("family").join(format!("{name}.crt")), cert).unwrap();
    let other = ghosts_i2p_netdb::family::FamilySigner::generate().unwrap();
    (signer, other)
}

fn write_family_key(
    tmp: &Fixture,
    data_name: &str,
    family: &str,
    signer: &ghosts_i2p_netdb::family::FamilySigner,
) {
    let dir = tmp.path().join(data_name).join("family");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{family}.key")), signer.to_pem()).unwrap();
}

#[test]
fn live_family_claim_activation_refresh_and_negative_admission() {
    use ghosts_i2p::live::LiveError;
    use ghosts_i2p_netdb::family::{FamilyCertificates, FamilyError};
    use ghosts_i2p_protocol::{
        identity::{KeyRole, PrivateKeys},
        router_info::{Options, RouterInfo, build_unpublished},
    };
    let tmp = Fixture::new();
    let certs_root = tmp.path().join("certs");
    let (signer, other_signer) = write_family_fixture(&certs_root, "alpha");
    let wall = SystemClock::default().wall().unwrap();
    let config = RouterConfig {
        network_id: 2,
        family: "alpha".to_owned(),
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "family-node").unwrap(),
        &config,
        wall,
    )
    .unwrap();
    write_family_key(&tmp, "family-node", "alpha", &signer);
    let mut node = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            certs_dir: Some(certs_root.clone()),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let node_id = node.identity();
    let info = RouterInfo::parse(node.descriptor()).unwrap();
    assert_eq!(info.family(), Some("alpha"));
    let signature = info
        .family_signature()
        .expect("family signature")
        .to_owned();
    assert_eq!(node.family_certificate_count(), 1);
    assert_eq!(node.peer_family(&node_id), Some("alpha"));
    let certs = FamilyCertificates::load_directory(&certs_root).unwrap();
    assert_eq!(certs.verify_router(&info), Ok(Some("alpha".to_owned())));

    std::thread::sleep(Duration::from_millis(5));
    assert!(node.refresh_local_info().unwrap());
    let refreshed = RouterInfo::parse(node.descriptor()).unwrap();
    assert_eq!(refreshed.family(), Some("alpha"));
    assert_eq!(refreshed.family_signature(), Some(signature.as_str()));
    assert_eq!(
        certs.verify_router(&refreshed),
        Ok(Some("alpha".to_owned()))
    );

    // A record for another router signed by the family authority is admitted
    // and records verified membership.
    let keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let peer_id =
        ghosts_i2p_core::wire::RouterHash::from_bytes(*keys.identity().ident_hash().as_bytes());
    let good_signature = signer.sign_claim("alpha", &peer_id).unwrap();
    let mut options = Options::new();
    options.insert("family", "alpha");
    options.insert("family.sig", &good_signature);
    let good = build_unpublished(&keys, wall, 2, &options).unwrap();
    let before = node.router_count();
    node.import_router_info(&good).unwrap();
    assert_eq!(node.router_count(), before + 1);
    assert_eq!(node.peer_family(&peer_id), Some("alpha"));

    // A known-family claim signed for a different identity is rejected before
    // admission and does not grant membership.
    let bad_signature = signer.sign_claim("alpha", &node_id).unwrap();
    let mut bad_options = Options::new();
    bad_options.insert("family", "alpha");
    bad_options.insert("family.sig", &bad_signature);
    let bad_keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let bad_id =
        ghosts_i2p_core::wire::RouterHash::from_bytes(*bad_keys.identity().ident_hash().as_bytes());
    let bad = build_unpublished(&bad_keys, wall, 2, &bad_options).unwrap();
    assert!(matches!(
        node.import_router_info(&bad),
        Err(LiveError::Family(FamilyError::Signature))
    ));
    assert_eq!(node.peer_family(&bad_id), None);
    // Unknown family claims are valid records but never become membership.
    let unknown_keys = PrivateKeys::generate(KeyRole::Router).unwrap();
    let unknown_id = ghosts_i2p_core::wire::RouterHash::from_bytes(
        *unknown_keys.identity().ident_hash().as_bytes(),
    );
    let unknown_signature = signer.sign_claim("unknown", &unknown_id).unwrap();
    let mut unknown_options = Options::new();
    unknown_options.insert("family", "unknown");
    unknown_options.insert("family.sig", &unknown_signature);
    let unknown = build_unpublished(&unknown_keys, wall, 2, &unknown_options).unwrap();
    node.import_router_info(&unknown).unwrap();
    assert_eq!(node.peer_family(&unknown_id), None);
    node.shutdown();

    // Missing certificate, missing key and mismatched key fail closed.
    let missing_cert_config = RouterConfig {
        network_id: 2,
        family: "alpha".to_owned(),
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "family-missing-cert").unwrap(),
        &missing_cert_config,
        wall,
    )
    .unwrap();
    assert!(matches!(
        LiveNode::new(
            router,
            &missing_cert_config,
            LiveSettings {
                listen: SocketAddr::from(([127, 0, 0, 1], 0)),
                advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
                ..LiveSettings::default()
            },
            None
        ),
        Err(LiveError::Family(FamilyError::Certificate))
    ));
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "family-missing-key").unwrap(),
        &config,
        wall,
    )
    .unwrap();
    assert!(matches!(
        LiveNode::new(
            router,
            &config,
            LiveSettings {
                listen: SocketAddr::from(([127, 0, 0, 1], 0)),
                advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
                certs_dir: Some(certs_root.clone()),
                ..LiveSettings::default()
            },
            None
        ),
        Err(LiveError::Family(FamilyError::Key))
    ));
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "family-wrong-key").unwrap(),
        &config,
        wall,
    )
    .unwrap();
    write_family_key(&tmp, "family-wrong-key", "alpha", &other_signer);
    assert!(matches!(
        LiveNode::new(
            router,
            &config,
            LiveSettings {
                listen: SocketAddr::from(([127, 0, 0, 1], 0)),
                advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
                certs_dir: Some(certs_root.clone()),
                ..LiveSettings::default()
            },
            None
        ),
        Err(LiveError::Family(FamilyError::Certificate))
    ));
}

#[test]
fn live_trust_family_restricts_peers_and_allows_member_sessions() {
    use ghosts_i2p::live::LiveError;
    use ghosts_i2p_netdb::family::FamilyError;
    let tmp = Fixture::new();
    let certs_root = tmp.path().join("certs");
    let (signer, _) = write_family_fixture(&certs_root, "trustedfamily");
    let wall = SystemClock::default().wall().unwrap();

    let config_a = RouterConfig {
        network_id: 2,
        trust_enabled: true,
        trust_family: "TrustedFamily".to_owned(),
        ..test_config()
    };
    let router_a = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "family-trust-a").unwrap(),
        &config_a,
        wall,
    )
    .unwrap();
    let mut a = LiveNode::new(
        router_a,
        &config_a,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            accept_transit: true,
            certs_dir: Some(certs_root.clone()),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let a_id = a.identity();
    assert!(a.trust_restricted());

    let config_b = RouterConfig {
        network_id: 2,
        family: "trustedfamily".to_owned(),
        ..test_config()
    };
    let router_b = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "family-trust-b").unwrap(),
        &config_b,
        wall,
    )
    .unwrap();
    write_family_key(&tmp, "family-trust-b", "trustedfamily", &signer);
    let mut b = LiveNode::new(
        router_b,
        &config_b,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 9)), 0)),
            certs_dir: Some(certs_root.clone()),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let b_id = b.identity();
    let mut c = live_node_with_settings(
        &tmp,
        "family-trust-c",
        2,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 10)), 0)),
            ..LiveSettings::default()
        },
    );
    let c_id = c.identity();

    // Both member and non-member records are admissible, but only the verified
    // member is trusted for connection.
    a.import_router_info(b.descriptor()).unwrap();
    a.import_router_info(c.descriptor()).unwrap();
    assert_eq!(a.peer_family(&b_id), Some("trustedfamily"));
    assert_eq!(a.peer_family(&c_id), None);
    assert!(matches!(
        a.connect(c.descriptor().to_vec(), c.listener_addr()),
        Err(LiveError::Untrusted)
    ));
    assert!(matches!(
        a.connect(b.descriptor().to_vec(), b.listener_addr()),
        Ok(id) if id == b_id
    ));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        if a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "family NTCP2 handshake timed out"
        );
    }
    // Untrusted inbound handshake is rejected based on the authenticated peer
    // record family claim.
    let _ = c.connect(a.descriptor().to_vec(), a.listener_addr());
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        c.poll_once(Duration::from_millis(2)).unwrap();
        if !c.established_peers().contains(&a_id) && c.connection_count() == 0 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "non-family inbound session was not rejected"
        );
    }
    assert_eq!(a.established_peers(), vec![b_id]);
    a.shutdown();
    b.shutdown();
    c.shutdown();
    drop(signer);

    // Configured trusted family without a loaded certificate fails closed.
    let config = RouterConfig {
        network_id: 2,
        trust_enabled: true,
        trust_family: "missingfamily".to_owned(),
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "family-trust-missing").unwrap(),
        &config,
        wall,
    )
    .unwrap();
    assert!(matches!(
        LiveNode::new(
            router,
            &config,
            LiveSettings {
                listen: SocketAddr::from(([127, 0, 0, 1], 0)),
                advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
                certs_dir: Some(tmp.path().join("certs")),
                ..LiveSettings::default()
            },
            None
        ),
        Err(LiveError::Family(FamilyError::Certificate))
    ));
}

fn establish_destination_session(
    prefix: &str,
) -> (Fixture, LiveNode, LiveNode, LiveNode, Hash32, Hash32) {
    let (tmp, mut a, mut b, mut x, da, db) = setup_destination_pair(prefix);
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let init = Message::new(
        Kind::Data,
        MessageId::new(400),
        expires,
        b"\x00\x00\x00\x04init",
    )
    .unwrap();
    a.start_destination_message(da, db, &init).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut b_events = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        b_events.extend(b.take_destination_received());
        if a.destination_session_ready(da, db)
            && b.destination_session_ready(db, da)
            && b_events.iter().any(|event| event.id == MessageId::new(400))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "destination session setup failed"
        );
    }
    (tmp, a, b, x, da, db)
}

fn poll_ratchet_nodes(
    a: &mut LiveNode,
    b: &mut LiveNode,
    x: &mut LiveNode,
    mut done: impl FnMut(&LiveNode, &LiveNode) -> bool,
) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if done(a, b) {
            return;
        }
        assert!(Instant::now() < deadline, "ratchet poll timed out");
    }
}

#[test]
fn live_ratchet_ack_status_rotation_and_reply_tunnel() {
    use ghosts_i2p_destination::garlic::Delivery as GarlicDelivery;
    let (_tmp, mut a, mut b, mut x, da, db) = establish_destination_session("ratchet-maintenance");
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);

    // First established message requests an ACK; the peer answers with an
    // empty encrypted ACK payload and the requester confirms the receipt.
    let first = Message::new(Kind::Data, MessageId::new(401), expires, b"ack-me").unwrap();
    a.send_destination_message(da, db, &first).unwrap();
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(b.take_destination_received());
        let ack_done = a
            .destination_session_status(da, db)
            .is_some_and(|status| status.acks_confirmed >= 1);
        let b_ack_sent = b
            .destination_session_status(db, da)
            .is_some_and(|status| status.acks_sent >= 1);
        if ack_done && b_ack_sent && got.iter().any(|event| event.id == MessageId::new(401)) {
            break;
        }
        assert!(Instant::now() < deadline, "ratchet ACK exchange failed");
    }
    a.request_destination_ack(da, db).unwrap();
    poll_ratchet_nodes(&mut a, &mut b, &mut x, |a, _| {
        a.destination_session_status(da, db)
            .is_some_and(|status| status.acks_confirmed >= 2 && status.ack_requests_sent >= 2)
    });

    // Session-bound DeliveryStatus token confirmation does not surface as an
    // application destination event.
    let token = a.request_destination_status(da, db).unwrap();
    assert_ne!(token.value(), 0);
    b.send_destination_status(db, da, token).unwrap();
    poll_ratchet_nodes(&mut a, &mut b, &mut x, |a, _| {
        a.destination_session_status(da, db)
            .is_some_and(|status| status.statuses_confirmed >= 1)
    });
    assert!(
        !a.take_destination_received()
            .iter()
            .any(|event| event.kind == Kind::DeliveryStatus)
    );
    assert!(
        b.destination_session_status(db, da)
            .is_some_and(|status| status.statuses_sent >= 1)
    );

    // Explicit forward rotation: B answers with reverse key and A rotates its
    // send tagset while old/current receive keys stay usable.
    let old_session = a.destination_session_status(da, db).unwrap().session_id;
    a.rotate_destination_session(da, db).unwrap();
    poll_ratchet_nodes(&mut a, &mut b, &mut x, |a, b| {
        a.destination_session_status(da, db).is_some_and(|status| {
            !status.rotation_pending && status.rotations_completed >= 1 && status.send_tagset == 1
        }) && b
            .destination_session_status(db, da)
            .is_some_and(|status| status.reverse_sent >= 1)
    });
    assert_eq!(
        a.destination_session_status(da, db).unwrap().session_id,
        old_session
    );
    let after_rotation =
        Message::new(Kind::Data, MessageId::new(402), expires, b"rotated-a").unwrap();
    a.send_destination_message(da, db, &after_rotation).unwrap();
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(b.take_destination_received());
        if got.iter().any(|event| event.id == MessageId::new(402)) {
            break;
        }
        assert!(Instant::now() < deadline, "post-rotation A->B failed");
    }

    // B rotates in the other direction and sends on its new send tagset.
    b.rotate_destination_session(db, da).unwrap();
    poll_ratchet_nodes(&mut a, &mut b, &mut x, |a, b| {
        b.destination_session_status(db, da).is_some_and(|status| {
            !status.rotation_pending && status.rotations_completed >= 1 && status.send_tagset == 1
        }) && a
            .destination_session_status(da, db)
            .is_some_and(|status| status.reverse_sent >= 1)
    });
    let reverse = Message::new(Kind::Data, MessageId::new(403), expires, b"rotated-b").unwrap();
    b.send_destination_message(db, da, &reverse).unwrap();
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(a.take_destination_received());
        if got.iter().any(|event| event.id == MessageId::new(403)) {
            break;
        }
        assert!(Instant::now() < deadline, "post-rotation B->A failed");
    }

    // A garlic clove with Delivery::Tunnel is forwarded through B's outbound
    // tunnel to the specified gateway/tunnel (reply-tunnel interoperability)
    // instead of being surfaced as a destination event.
    let (gateway, tunnel) = a
        .destination_inbound_lease(da)
        .unwrap_or_else(|| a.inbound_lease().unwrap());
    let inner = Message::new(
        Kind::Data,
        MessageId::new(501),
        expires,
        b"\x00\x00\x00\x0creply-tunnel",
    )
    .unwrap();
    a.send_destination_clove(
        da,
        db,
        GarlicDelivery::Tunnel {
            gateway,
            id: tunnel,
        },
        &inner,
    )
    .unwrap();
    let _ = b.take_destination_received();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut delivered = None;
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        for received in a.take_received() {
            if received.kind == Kind::Data
                && received.id == MessageId::new(501)
                && received.payload == b"\x00\x00\x00\x0creply-tunnel"
            {
                delivered = Some(received);
            }
        }
        if delivered.is_some()
            && b.destination_session_status(db, da)
                .is_some_and(|status| status.forwarded_cloves >= 1)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "tunnel-delivered clove was not forwarded"
        );
    }
    assert!(delivered.is_some());
    assert!(
        !b.take_destination_received()
            .iter()
            .any(|event| event.id == MessageId::new(501))
    );

    // Termination is delivered, removes both mappings/table generations, and a
    // fresh handshake can establish a new session generation.
    a.terminate_destination_session(da, db).unwrap();
    poll_ratchet_nodes(&mut a, &mut b, &mut x, |a, b| {
        !a.destination_session_ready(da, db) && !b.destination_session_ready(db, da)
    });
    assert!(a.destination_session_status(da, db).is_none());
    assert!(b.destination_session_status(db, da).is_none());
    assert!(matches!(
        a.send_destination_message(da, db, &first),
        Err(ghosts_i2p::live::LiveError::NotConfigured)
    ));
    let restarted = Message::new(
        Kind::Data,
        MessageId::new(601),
        expires,
        b"\x00\x00\x00\x04again",
    )
    .unwrap();
    a.start_destination_message(da, db, &restarted).unwrap();
    let mut got = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        got.extend(b.take_destination_received());
        if a.destination_session_ready(da, db)
            && b.destination_session_ready(db, da)
            && got.iter().any(|event| event.id == MessageId::new(601))
        {
            break;
        }
        assert!(Instant::now() < deadline, "post-termination restart failed");
    }
    assert_ne!(
        a.destination_session_status(da, db).unwrap().session_id,
        old_session
    );
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_destination_ns_retry_establishes_and_deduplicates_payload() {
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair_with("ns-retry", |s| {
        s.destination_handshake_retry = Duration::from_millis(40);
        s.destination_handshake_timeout = Duration::from_secs(5);
    });
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let message = Message::new(Kind::Data, MessageId::new(701), expires, b"retry-payload").unwrap();
    a.start_destination_message(da, db, &message).unwrap();
    // Keep A and the transit hop moving while B is not polled, forcing NS
    // retries to queue. Fresh ephemerals replace the pending transcript.
    let pause = Instant::now() + Duration::from_millis(180);
    while Instant::now() < pause {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
    }
    let attempts = a.destination_handshake_attempts(da, db).unwrap();
    assert!(
        attempts >= 2,
        "automatic NS retry did not advance: attempts={attempts}"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut events = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        events.extend(b.take_destination_received());
        if a.destination_session_ready(da, db)
            && b.destination_session_ready(db, da)
            && events.iter().any(|event| event.id == MessageId::new(701))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "NS retry did not establish destination session"
        );
    }
    let drain = Instant::now() + Duration::from_millis(250);
    while Instant::now() < drain {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        events.extend(b.take_destination_received());
    }
    assert_eq!(
        events
            .iter()
            .filter(|event| event.id == MessageId::new(701))
            .count(),
        1,
        "retried NS payload was delivered more than once"
    );
    assert_eq!(a.destination_handshake_attempts(da, db), None);
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_destination_nsr_retry_establishes_and_clears_on_confirmation() {
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair_with("nsr-retry", |s| {
        s.destination_handshake_retry = Duration::from_millis(120);
        s.destination_handshake_timeout = Duration::from_secs(5);
    });
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let message = Message::new(Kind::Data, MessageId::new(704), expires, b"nsr-retry").unwrap();
    a.start_destination_message(da, db, &message).unwrap();
    // Flush the single NS toward B without reaching the retry interval.
    let flush = Instant::now() + Duration::from_millis(25);
    while Instant::now() < flush {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
    }
    assert_eq!(a.destination_handshake_attempts(da, db), Some(1));
    // Let B accept the NS and retry the identical NSR while A is paused.
    let retry_start = Instant::now();
    while retry_start.elapsed() < Duration::from_millis(300) {
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if retry_start.elapsed() > Duration::from_millis(260)
            && b.destination_reply_attempts(db, da).is_some_and(|n| n >= 2)
        {
            break;
        }
    }
    let reply_attempts = b.destination_reply_attempts(db, da).unwrap_or(0);
    assert!(
        reply_attempts >= 2,
        "automatic NSR retry did not advance: attempts={reply_attempts}"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut events = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        events.extend(b.take_destination_received());
        if a.destination_session_ready(da, db)
            && b.destination_session_ready(db, da)
            && events.iter().any(|event| event.id == MessageId::new(704))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "retried NSR did not establish destination session"
        );
    }
    // Any authenticated existing-session traffic confirms the NSR flight.
    let follow = Message::new(Kind::Data, MessageId::new(705), expires, b"confirmed-nsr").unwrap();
    a.send_destination_message(da, db, &follow).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        events.extend(b.take_destination_received());
        if events.iter().any(|event| event.id == MessageId::new(705))
            && b.destination_reply_attempts(db, da).is_none()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "NSR reply flight was not cleared after confirmation"
        );
    }
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_destination_handshake_retry_expires_at_deadline() {
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair_with("ns-timeout", |s| {
        s.destination_handshake_retry = Duration::from_millis(25);
        s.destination_handshake_timeout = Duration::from_millis(140);
    });
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let message = Message::new(Kind::Data, MessageId::new(706), expires, b"timeout").unwrap();
    a.start_destination_message(da, db, &message).unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        if a.destination_handshake_attempts(da, db).is_none() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "pending destination handshake did not expire"
        );
    }
    assert_eq!(a.destination_handshake_attempts(da, db), None);
    assert!(!a.destination_session_ready(da, db));
    assert_eq!(a.destination_session_status(da, db), None);
    let _ = (
        b.poll_once(Duration::from_millis(2)),
        x.poll_once(Duration::from_millis(2)),
    );
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_withdrawn_leaseset_stays_withdrawn_until_republished() {
    let (_tmp, mut a, mut b, mut x, _da, _db) = setup_destination_pair_with("withdraw", |s| {
        s.lease_set_publish_interval = Duration::from_millis(40);
    });
    let x_id = x.identity();
    let destination = a.create_local_destination().unwrap();
    assert_eq!(a.publish_local_leaseset(destination, &[x_id]).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.get_leaseset(destination).unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "LeaseSet was not stored");
    }
    assert_eq!(a.withdraw_local_leaseset(destination, &[x_id]).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.get_leaseset(destination).unwrap().is_none() {
            break;
        }
        assert!(Instant::now() < deadline, "withdrawal was not stored");
    }
    // Several periodic publication intervals must not resurrect the withdrawal.
    let deadline = Instant::now() + Duration::from_millis(240);
    while Instant::now() < deadline {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
    }
    assert!(
        x.get_leaseset(destination).unwrap().is_none(),
        "periodic refresh republished a withdrawn LeaseSet"
    );
    assert_eq!(a.publish_local_leaseset(destination, &[x_id]).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.get_leaseset(destination).unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "republished LeaseSet missing");
    }
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_streaming_limits_duplicate_syn_and_echo_pongs() {
    use ghosts_i2p_core::config::{DestinationOptions, ParseLimits};
    use ghosts_i2p_destination::{
        datagram::{PROTOCOL_STREAMING, encode_data_message},
        streaming::{
            FLAG_ECHO, FLAG_SYN, MAX_PACKET_SIZE as STREAM_MAX_PACKET_SIZE, Packet as StreamPacket,
            State as StreamState,
        },
    };
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("stream-policy-edges");
    let policy =
        |text: &str| DestinationOptions::parse(text, ParseLimits::default(), false).unwrap();
    b.set_stream_policy(
        db,
        policy(
            "i2p.streaming.maxConcurrentStreams=2\ni2p.streaming.maxConnsPerMinute=1\ni2p.streaming.answerPings=true\ni2p.streaming.maxResends=1",
        ),
    );
    let c1 = a.stream_connect(da, db).unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut accepted = Vec::new();
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        accepted.extend(b.take_stream_accepted());
        if let Some(&first) = accepted.first()
            && a.stream_state(c1) == Some(StreamState::Established)
            && b.stream_state(first) == Some(StreamState::Established)
        {
            break;
        }
        assert!(Instant::now() < deadline, "first stream did not establish");
    }
    assert_eq!(accepted.len(), 1);
    // Per-minute incoming connection limit rejects a second SYN without
    // creating another stream.
    let c2 = a.stream_connect(da, db).unwrap();
    let settle = Instant::now() + Duration::from_millis(160);
    while Instant::now() < settle {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
    }
    assert!(b.take_stream_accepted().is_empty());
    assert_eq!(a.stream_state(c2), Some(StreamState::SynSent));
    // Lift the per-minute cap; the next SYN fits under maxConcurrentStreams=2
    // (the rejected second SYN never created a stream).
    b.set_stream_policy(
        db,
        policy(
            "i2p.streaming.maxConcurrentStreams=2\ni2p.streaming.maxConnsPerMinute=0\ni2p.streaming.answerPings=true",
        ),
    );
    let c3 = a.stream_connect(da, db).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut third = None;
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if let Some(id) = b.take_stream_accepted().into_iter().next() {
            third = Some(id);
        }
        if third.is_some() && a.stream_state(c3) == Some(StreamState::Established) {
            break;
        }
        assert!(Instant::now() < deadline, "third stream was not accepted");
    }
    // Lowering the concurrency cap to one rejects further incoming SYNs.
    b.set_stream_policy(
        db,
        policy("i2p.streaming.maxConcurrentStreams=1\ni2p.streaming.answerPings=true"),
    );
    let c4 = a.stream_connect(da, db).unwrap();
    let settle = Instant::now() + Duration::from_millis(160);
    while Instant::now() < settle {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
    }
    assert!(b.take_stream_accepted().is_empty());
    assert_eq!(a.stream_state(c4), Some(StreamState::SynSent));

    // Echo ping gets a pong only when answerPings is enabled.
    b.set_stream_policy(
        db,
        policy("i2p.streaming.maxConcurrentStreams=8\ni2p.streaming.answerPings=true"),
    );
    let wall = SystemClock::default().wall().unwrap();
    let expires = ghosts_i2p_core::time::Timestamp::from_millis(wall.millis() + 60_000);
    let ping = StreamPacket {
        send_stream: 0x01020304,
        receive_stream: 0,
        seqn: 0,
        ack_through: 0,
        nacks: Vec::new(),
        resend_delay: 0,
        flags: FLAG_ECHO,
        options: Vec::new(),
        payload: b"ping".to_vec(),
    };
    let ping_wire = encode_data_message(
        0,
        0,
        PROTOCOL_STREAMING,
        &ping.encode(STREAM_MAX_PACKET_SIZE).unwrap(),
    )
    .unwrap();
    let ping_message = Message::new(Kind::Data, MessageId::new(710), expires, &ping_wire).unwrap();
    a.send_destination_message(da, db, &ping_message).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if a.take_stream_pongs()
            .iter()
            .any(|(local, remote, id)| *local == da && *remote == db && *id == 0x01020304)
        {
            break;
        }
        assert!(Instant::now() < deadline, "streaming echo pong missing");
    }
    b.set_stream_policy(db, policy("i2p.streaming.answerPings=false"));
    let ping_message = Message::new(Kind::Data, MessageId::new(711), expires, &ping_wire).unwrap();
    a.send_destination_message(da, db, &ping_message).unwrap();
    let settle = Instant::now() + Duration::from_millis(160);
    while Instant::now() < settle {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
    }
    assert!(
        a.take_stream_pongs().is_empty(),
        "answerPings=false still replied to echo"
    );

    // Duplicate incoming SYN reuses the existing stream and re-emits SYN-ACK.
    b.set_stream_policy(
        db,
        policy("i2p.streaming.maxConcurrentStreams=16\ni2p.streaming.answerPings=true"),
    );
    let syn = StreamPacket {
        send_stream: 0,
        receive_stream: 0x11223344,
        seqn: 0,
        ack_through: 0,
        nacks: Vec::new(),
        resend_delay: 0,
        flags: FLAG_SYN,
        options: Vec::new(),
        payload: Vec::new(),
    };
    let syn_wire = encode_data_message(
        0,
        0,
        PROTOCOL_STREAMING,
        &syn.encode(STREAM_MAX_PACKET_SIZE).unwrap(),
    )
    .unwrap();
    let first_syn = Message::new(Kind::Data, MessageId::new(712), expires, &syn_wire).unwrap();
    a.send_destination_message(da, db, &first_syn).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_syn = false;
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if let Some(id) = b.take_stream_accepted().into_iter().next() {
            saw_syn = id != 0;
        }
        if saw_syn {
            break;
        }
        assert!(Instant::now() < deadline, "manual SYN was not accepted");
    }
    let duplicate_syn = Message::new(Kind::Data, MessageId::new(713), expires, &syn_wire).unwrap();
    a.send_destination_message(da, db, &duplicate_syn).unwrap();
    let settle = Instant::now() + Duration::from_millis(180);
    while Instant::now() < settle {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
    }
    assert!(
        b.take_stream_accepted().is_empty(),
        "duplicate SYN created another stream"
    );
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn web_console_serves_translated_pages_services_peers_logs_and_config() {
    use ghosts_i2p::control::Control;
    use std::{
        io::{Read, Write},
        net::TcpStream,
    };
    let tmp = Fixture::new();
    let config = RouterConfig {
        network_id: 2,
        http_enabled: true,
        http_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        http_port: 0,
        http_auth: false,
        http_user: "console-user".to_owned(),
        http_pass: "console-password".to_owned(),
        http_strict_headers: true,
        http_hostname: "console.test".to_owned(),
        http_webroot: "/console".to_owned(),
        http_lang: "french".to_owned(),
        http_show_total_tcsr: true,
        http_theme: "dark".to_owned(),
        log_level: ghosts_i2p_core::config::LogLevel::Info,
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "web-console-pages").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut node = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ..LiveSettings::default()
        },
        Some(Control::local()),
    )
    .unwrap();
    let destination = node.create_local_destination().unwrap();
    let _socks = node
        .enable_socks_proxy(SocketAddr::from(([127, 0, 0, 1], 0)), destination)
        .unwrap();
    let mut peer = live_node(&tmp, "web-console-peer", 2);
    let peer_id = peer.identity();
    let node_id = node.identity();
    connect_pair(&mut node, &mut peer, peer_id, node_id);
    let peer_hex: String = peer_id
        .as_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let addr = node.web_console_addr().unwrap();
    let request = |node: &mut LiveNode, method: &str, path: &str| -> String {
        let text =
            format!("{method} {path} HTTP/1.1\r\nHost: console.test\r\nConnection: close\r\n\r\n");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream.write_all(text.as_bytes()).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            let mut response = Vec::new();
            stream.read_to_end(&mut response).unwrap();
            let _ = tx.send(String::from_utf8_lossy(&response).into_owned());
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            node.poll_once(Duration::from_millis(2)).unwrap();
            if let Ok(response) = rx.try_recv() {
                return response;
            }
            assert!(Instant::now() < deadline, "web page timed out");
        }
    };
    let status = request(&mut node, "GET", "/console");
    assert!(status.starts_with("HTTP/1.1 200 "), "{status}");
    assert!(status.contains("lang=\"fr\""));
    assert!(status.contains("data-theme=\"dark\""));
    assert!(status.contains("Routeur Ghosts-I2P"));
    assert!(status.contains("État du routeur"));
    assert!(status.contains("Taux global de création de tunnels"));
    assert!(status.contains("href=\"/console/tunnels\""));
    assert!(status.contains("href=\"/console/config\""));

    let tunnels = request(&mut node, "GET", "/console/tunnels");
    assert!(tunnels.starts_with("HTTP/1.1 200 "), "{tunnels}");
    assert!(tunnels.contains("Tunnels et services clients"));
    assert!(tunnels.contains("Services"));
    assert!(tunnels.contains("SOCKS"));
    assert!(tunnels.contains("127.0.0.1"));
    let alias = request(&mut node, "GET", "/console/services");
    assert!(alias.contains("Tunnels et services clients"));

    let peers = request(&mut node, "GET", "/console/peers/");
    assert!(peers.starts_with("HTTP/1.1 200 "), "{peers}");
    assert!(peers.contains("Pairs"));
    assert!(peers.contains("ntcp2"));
    assert!(peers.contains(&peer_hex));
    let peers_head = request(&mut node, "HEAD", "/console/peers");
    assert!(peers_head.starts_with("HTTP/1.1 200 "), "{peers_head}");
    assert!(peers_head.ends_with("\r\n\r\n"));
    assert!(!peers_head.contains("<table"));

    let logs = request(&mut node, "GET", "/console/logs?limit=32&level=info");
    assert!(logs.starts_with("HTTP/1.1 200 "), "{logs}");
    assert!(logs.contains("Journaux"));
    assert!(logs.contains("live runtime started"), "{logs}");
    assert!(logs.contains("session established with"));
    assert!(logs.contains("Entrées de journal perdues"));
    assert!(logs.contains("name=\"limit\""));
    let filtered = request(&mut node, "GET", "/console/logs?level=warn");
    assert!(filtered.starts_with("HTTP/1.1 200 "), "{filtered}");
    assert!(filtered.contains("Aucun"));
    assert!(!request(&mut node, "GET", "/console/logs?limit=999").starts_with("HTTP/1.1 200 "));
    assert!(!request(&mut node, "GET", "/console/logs?bad=1").starts_with("HTTP/1.1 200 "));

    let config_page = request(&mut node, "GET", "/console/config");
    assert!(config_page.starts_with("HTTP/1.1 200 "), "{config_page}");
    assert!(config_page.contains("Configuration"));
    assert!(config_page.contains("Bande passante (KiB/s)"));
    assert!(config_page.contains("Français (french)"));
    assert!(config_page.contains("console.test"));
    assert!(!config_page.contains("console-password"));
    let missing = request(&mut node, "GET", "/console/missing");
    assert!(missing.starts_with("HTTP/1.1 404 "), "{missing}");
    peer.shutdown();
    node.shutdown();
}

#[test]
fn live_b33_socks_resolution_decrypts_encrypted_leaseset_and_relays() {
    use ghosts_i2p_core::{
        config::{DestinationOptions, ParseLimits},
        encoding::{Limits, base64_encode},
    };
    use ghosts_i2p_crypto::blinding::date_string;
    use std::{
        io::{Read, Write},
        net::TcpStream as StdTcpStream,
        sync::mpsc,
        thread,
    };
    let (_tmp, mut a, mut b, mut x, _da, db) = setup_destination_pair("b33-runtime");
    let destination = a.create_local_destination().unwrap();
    let psk = [7u8; 32];
    let mut encoded = [0u8; 64];
    let written = base64_encode(
        &psk,
        &mut encoded,
        Limits {
            input: 32,
            output: 64,
        },
    )
    .unwrap();
    let psk_b64 = std::str::from_utf8(&encoded[..written]).unwrap();
    let a_policy = DestinationOptions::parse(
        &format!(
            "i2cp.leaseSetType=5\ni2cp.leaseSetAuthType=2\ni2cp.leaseSetClient.psk=client:{psk_b64}"
        ),
        ParseLimits::default(),
        false,
    )
    .unwrap();
    a.set_stream_policy(destination, a_policy);
    let b_policy = DestinationOptions::parse(
        &format!("i2cp.leaseSetType=5\ni2cp.leaseSetPrivKey={psk_b64}"),
        ParseLimits::default(),
        false,
    )
    .unwrap();
    b.set_stream_policy(db, b_policy);
    let x_id = x.identity();
    assert_eq!(a.publish_local_leaseset(destination, &[x_id]).unwrap(), 1);
    let wall = SystemClock::default().wall().unwrap();
    let blinded = a.local_destination_blinding_key(destination).unwrap();
    let store_key = Hash32::from_bytes(blinded.store_hash(&date_string(wall.seconds())).unwrap());
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.encrypted_leaseset_cached(store_key) {
            break;
        }
        assert!(Instant::now() < deadline, "encrypted LeaseSet not cached");
    }
    let b33 = format!("{}.b33.i2p", blinded.to_b33().unwrap());
    assert_eq!(
        b.address_book_mut().resolve_b33(&b33).unwrap(),
        Some(blinded)
    );
    let socks_addr = b
        .enable_socks_proxy(SocketAddr::from(([127, 0, 0, 1], 0)), db)
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let client_host = b33.clone();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let mut stream = StdTcpStream::connect(socks_addr).map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            stream.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
            let mut selected = [0u8; 2];
            stream
                .read_exact(&mut selected)
                .map_err(|e| e.to_string())?;
            if selected != [5, 0] {
                return Err(format!("bad method selection {selected:?}"));
            }
            let mut request = vec![5, 1, 0, 3, client_host.len() as u8];
            request.extend_from_slice(client_host.as_bytes());
            request.extend_from_slice(&80u16.to_be_bytes());
            stream.write_all(&request).map_err(|e| e.to_string())?;
            let mut reply = [0u8; 10];
            stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
            if reply[0] != 5 || reply[1] != 0 {
                return Err(format!("SOCKS5 connect failed {reply:?}"));
            }
            stream.write_all(b"b33-ping").map_err(|e| e.to_string())?;
            let mut echoed = [0u8; 8];
            stream.read_exact(&mut echoed).map_err(|e| e.to_string())?;
            Ok(echoed.to_vec())
        })();
        let _ = tx.send(result);
    });
    let mut accepted = None;
    let deadline = Instant::now() + Duration::from_secs(25);
    let answer = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if accepted.is_none() {
            accepted = a.take_stream_accepted().into_iter().next();
        }
        if let Some(conn) = accepted {
            let data = a.stream_read(conn).unwrap();
            if !data.is_empty() {
                a.stream_write(conn, &data).unwrap();
            }
        }
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(
            Instant::now() < deadline,
            "b33 SOCKS relay timed out; resolved={:?}",
            b.blinded_destination_resolved(&blinded)
        );
    };
    assert_eq!(answer.unwrap(), b"b33-ping");
    assert_eq!(b.blinded_destination_resolved(&blinded), Some(destination));
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_sam_cross_connection_subsession_and_transient_destination() {
    use std::{
        io::{Read, Write},
        net::TcpStream as StdTcpStream,
        sync::mpsc,
        thread,
    };
    let (_tmp, mut a, mut b, mut x, da, db) = setup_destination_pair("sam-cross");
    let a_sam = a
        .enable_sam(SocketAddr::from(([127, 0, 0, 1], 0)), da)
        .unwrap();
    let b_sam = b
        .enable_sam(SocketAddr::from(([127, 0, 0, 1], 0)), db)
        .unwrap();
    let da64 = sam_b64(a.local_destination_public(da).unwrap());
    let db64 = sam_b64(b.local_destination_public(db).unwrap());
    let db64_master = db64.clone();
    let (done_tx, done_rx) = mpsc::channel();
    let (ready_tx, ready_rx) = mpsc::channel();
    let b_master = thread::spawn(move || -> Result<(), String> {
        let mut s = StdTcpStream::connect(b_sam).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        sam_send_line(&mut s, "HELLO VERSION MIN=3.3 MAX=3.3")?;
        if !sam_read_line(&mut s)?.starts_with("HELLO REPLY RESULT=OK") {
            return Err("master HELLO failed".into());
        }
        sam_send_line(
            &mut s,
            &format!("SESSION CREATE STYLE=MASTER ID=mb DESTINATION={db64_master}"),
        )?;
        if !sam_read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
            return Err("master create failed".into());
        }
        sam_send_line(&mut s, "SESSION ADD STYLE=STREAM ID=sb")?;
        if !sam_read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
            return Err("subsession add failed".into());
        }
        let _ = ready_tx.send(());
        let _ = done_rx.recv_timeout(Duration::from_secs(20));
        Ok(())
    });
    let setup_deadline = Instant::now() + Duration::from_secs(10);
    while ready_rx.try_recv().is_err() {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        assert!(Instant::now() < setup_deadline, "B master setup timed out");
    }
    let (accept_ready_tx, accept_ready_rx) = mpsc::channel();
    let b_accept = thread::spawn(move || -> Result<(), String> {
        let mut s = StdTcpStream::connect(b_sam).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        sam_send_line(&mut s, "HELLO VERSION MIN=3.3 MAX=3.3")?;
        if !sam_read_line(&mut s)?.starts_with("HELLO REPLY RESULT=OK") {
            return Err("accept HELLO failed".into());
        }
        sam_send_line(&mut s, "STREAM ACCEPT ID=sb")?;
        let _ = accept_ready_tx.send(());
        if !sam_read_line(&mut s)?.starts_with("STREAM STATUS RESULT=OK") {
            return Err("cross-connection STREAM ACCEPT failed".into());
        }
        let mut buf = [0u8; 1024];
        loop {
            match s.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        Ok(())
    });
    let accept_deadline = Instant::now() + Duration::from_secs(10);
    while accept_ready_rx.try_recv().is_err() {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        assert!(Instant::now() < accept_deadline, "B accept setup timed out");
    }
    for _ in 0..25 {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
    }
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let mut s = StdTcpStream::connect(a_sam).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
            s.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
            sam_send_line(&mut s, "HELLO VERSION MIN=3.3 MAX=3.3")?;
            if !sam_read_line(&mut s)?.starts_with("HELLO REPLY RESULT=OK") {
                return Err("A HELLO failed".into());
            }
            sam_send_line(&mut s, "SESSION CREATE STYLE=STREAM ID=tr")?;
            let transient = sam_read_line(&mut s)?;
            if !transient.starts_with("SESSION STATUS RESULT=OK DESTINATION=") {
                return Err(format!("transient create failed: {transient}"));
            }
            sam_send_line(&mut s, "SESSION REMOVE ID=tr")?;
            if !sam_read_line(&mut s)?.contains("RESULT=OK") {
                return Err("transient remove failed".into());
            }
            sam_send_line(
                &mut s,
                &format!("SESSION CREATE STYLE=STREAM ID=sa DESTINATION={da64}"),
            )?;
            if !sam_read_line(&mut s)?.starts_with("SESSION STATUS RESULT=OK") {
                return Err("A SESSION failed".into());
            }
            sam_send_line(&mut s, &format!("STREAM CONNECT ID=sa DESTINATION={db64}"))?;
            if !sam_read_line(&mut s)?.starts_with("STREAM STATUS RESULT=OK") {
                return Err("A CONNECT failed".into());
            }
            s.write_all(b"cross-sam").map_err(|e| e.to_string())?;
            let mut echoed = [0u8; 9];
            s.read_exact(&mut echoed).map_err(|e| e.to_string())?;
            Ok(echoed.to_vec())
        })();
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(25);
    let answer = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(
            Instant::now() < deadline,
            "cross-connection SAM relay timed out"
        );
    };
    assert_eq!(answer.unwrap(), b"cross-sam");
    let _ = done_tx.send(());
    let _ = b_accept.join().unwrap();
    let _ = b_master.join().unwrap();
    for _ in 0..50 {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
    }
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_i2cp_option_matrix_and_host_destination_lookup() {
    use ghosts_i2p_client::i2cp::{
        CREATE_SESSION, DEST_LOOKUP, DEST_REPLY, HOST_LOOKUP, HOST_REPLY, PROTOCOL_BYTE,
        SESSION_STATUS, STATUS_CREATED, encode_frame,
    };
    use ghosts_i2p_protocol::identity::{IdentityEx, KeyRole, PrivateKeys};
    use std::{
        io::{Read, Write},
        net::TcpStream as StdTcpStream,
        sync::mpsc,
        thread,
    };
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "i2cp-live-options", 2);
    let keys = PrivateKeys::generate(KeyRole::Destination).unwrap();
    let public = keys.identity().to_bytes();
    let public_b64 = sam_b64(public.clone());
    let mapping = [
        ("i2p.streaming.profile", "2"),
        ("i2p.closeIdleTime", "5000"),
        ("i2cp.leaseSetType", "5"),
        ("i2cp.leaseSetEncType", "4,0"),
    ];
    let mut options = Vec::new();
    for (key, value) in mapping {
        options.push(key.len() as u8);
        options.extend_from_slice(key.as_bytes());
        options.push(b'=');
        options.push(value.len() as u8);
        options.extend_from_slice(value.as_bytes());
        options.push(b';');
    }
    let mut signed = keys.identity().to_bytes();
    signed.extend_from_slice(&(options.len() as u16).to_be_bytes());
    signed.extend_from_slice(&options);
    signed.extend_from_slice(&1000u64.to_be_bytes());
    let sig = keys.sign(&signed);
    signed.extend_from_slice(&sig);
    let identity = IdentityEx::from_bytes(&public).unwrap().0;
    let ident_hash = *identity.ident_hash().as_bytes();
    let local = node.import_local_destination(keys).unwrap();
    node.address_book_mut()
        .insert_local("alice.i2p", &public_b64)
        .unwrap();
    let addr = node
        .enable_i2cp(SocketAddr::from(([127, 0, 0, 1], 0)), local)
        .unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<(Vec<u8>, Vec<u8>), String> {
            let mut s = StdTcpStream::connect(addr).map_err(|e| e.to_string())?;
            s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            s.write_all(&[PROTOCOL_BYTE]).map_err(|e| e.to_string())?;
            let send = |s: &mut StdTcpStream, kind: u8, payload: &[u8]| -> Result<(), String> {
                s.write_all(&encode_frame(kind, payload).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())
            };
            let read = |s: &mut StdTcpStream| -> Result<(u8, Vec<u8>), String> {
                let mut len = [0u8; 4];
                s.read_exact(&mut len).map_err(|e| e.to_string())?;
                let n = u32::from_be_bytes(len) as usize;
                let mut body = vec![0u8; 1 + n];
                s.read_exact(&mut body).map_err(|e| e.to_string())?;
                Ok((body[0], body[1..].to_vec()))
            };
            send(&mut s, CREATE_SESSION, &signed)?;
            let (kind, payload) = read(&mut s)?;
            if kind != SESSION_STATUS || payload.len() != 3 || payload[2] != STATUS_CREATED {
                return Err(format!("bad create status {kind} {payload:?}"));
            }
            let sid = u16::from_be_bytes([payload[0], payload[1]]);
            let mut lookup = sid.to_be_bytes().to_vec();
            lookup.extend_from_slice(&9u32.to_be_bytes());
            lookup.extend_from_slice(&5000u32.to_be_bytes());
            lookup.push(1);
            lookup.push(b"alice.i2p".len() as u8);
            lookup.extend_from_slice(b"alice.i2p");
            send(&mut s, HOST_LOOKUP, &lookup)?;
            let (kind, payload) = read(&mut s)?;
            if kind != HOST_REPLY || payload.len() < 7 || payload[6] != 0 {
                return Err(format!("bad host reply {kind} {payload:?}"));
            }
            if &payload[7..] != public.as_slice() {
                return Err("host reply identity mismatch".into());
            }
            send(&mut s, DEST_LOOKUP, &ident_hash)?;
            let (kind, payload) = read(&mut s)?;
            if kind != DEST_REPLY || payload != public {
                return Err(format!("bad dest reply {kind} {}", payload.len()));
            }
            Ok((payload, public))
        })();
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let answer = loop {
        node.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(Instant::now() < deadline, "live I2CP lookup timed out");
    };
    let (dest_reply, identity_bytes) = answer.unwrap();
    assert_eq!(dest_reply, identity_bytes);
    node.shutdown();
}

fn bob_command_exchange(
    nodes: &mut [&mut LiveNode],
    addr: SocketAddr,
    commands: Vec<String>,
) -> Result<Vec<String>, String> {
    use std::{net::TcpStream as StdTcpStream, sync::mpsc, thread};
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<String>, String> {
            let mut stream = StdTcpStream::connect(addr).map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            let banner_version = sam_read_line(&mut stream)?;
            let banner_ok = sam_read_line(&mut stream)?;
            if banner_version != "BOB 00.00.10" || banner_ok != "OK" {
                return Err(format!(
                    "unexpected BOB banner {banner_version} / {banner_ok}"
                ));
            }
            let mut replies = Vec::new();
            for command in commands {
                sam_send_line(&mut stream, &command)?;
                replies.push(sam_read_line(&mut stream)?);
            }
            Ok(replies)
        })();
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        for node in nodes.iter_mut() {
            node.poll_once(Duration::from_millis(2)).unwrap();
        }
        if let Ok(result) = rx.try_recv() {
            return result;
        }
        assert!(Instant::now() < deadline, "BOB command exchange timed out");
    }
}

fn bob_hash_from_public(public_b64: &str) -> Hash32 {
    use ghosts_i2p_core::encoding::{Limits, base64_decode};
    let input = public_b64.as_bytes();
    let mut bytes = vec![0u8; 1024];
    let capacity = bytes.len();
    let n = base64_decode(
        input,
        &mut bytes,
        Limits {
            input: input.len(),
            output: capacity,
        },
    )
    .unwrap();
    let (identity, _) = ghosts_i2p_protocol::identity::IdentityEx::from_bytes(&bytes[..n]).unwrap();
    Hash32::from_bytes(*identity.ident_hash().as_bytes())
}

#[test]
fn live_bob_standard_tunnel_relays_through_i2p() {
    use std::{
        io::{Read, Write},
        net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream},
        sync::mpsc,
        thread,
    };
    let (_tmp, mut a, mut b, mut x, _da, _db) = setup_destination_pair("bob-std");
    let x_id = x.identity();
    let a_bob = a.enable_bob(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let b_bob = b.enable_bob(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
    let free_port = || {
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let a_in_port = free_port();
    let echo_listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    let echo_thread = thread::spawn(move || {
        let (mut stream, _) = echo_listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut data = [0u8; 10];
        stream.read_exact(&mut data).unwrap();
        stream.write_all(&data).unwrap();
    });
    let b_replies = bob_command_exchange(
        &mut [&mut a, &mut b, &mut x],
        b_bob,
        vec![
            "setnick btun".to_owned(),
            "newkeys".to_owned(),
            "outhost 127.0.0.1".to_owned(),
            format!("outport {}", echo_addr.port()),
            "quiet true".to_owned(),
            "start".to_owned(),
            "status btun".to_owned(),
        ],
    )
    .unwrap();
    assert_eq!(b_replies[0], "OK Nickname set to btun");
    let public_b = b_replies[1].strip_prefix("OK ").unwrap().to_owned();
    assert_eq!(b_replies[5], "OK Tunnel starting");
    assert!(b_replies[6].contains("RUNNING: true"), "{b_replies:?}");
    assert!(b_replies[6].contains("QUIET: true"), "{b_replies:?}");
    let bob_b_hash = bob_hash_from_public(&public_b);
    assert_eq!(b.publish_local_leaseset(bob_b_hash, &[x_id]).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.get_leaseset(bob_b_hash).unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "BOB B LeaseSet not stored");
    }

    let a_replies = bob_command_exchange(
        &mut [&mut a, &mut b, &mut x],
        a_bob,
        vec![
            "setnick atun".to_owned(),
            "newkeys".to_owned(),
            "inhost 127.0.0.1".to_owned(),
            format!("inport {a_in_port}"),
            "start".to_owned(),
            "status atun".to_owned(),
        ],
    )
    .unwrap();
    let public_a = a_replies[1].strip_prefix("OK ").unwrap().to_owned();
    assert_eq!(a_replies[4], "OK Tunnel starting");
    assert!(a_replies[5].contains("RUNNING: true"), "{a_replies:?}");
    let bob_a_hash = bob_hash_from_public(&public_a);
    assert_eq!(a.publish_local_leaseset(bob_a_hash, &[x_id]).unwrap(), 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if x.get_leaseset(bob_a_hash).unwrap().is_some() {
            break;
        }
        assert!(Instant::now() < deadline, "BOB A LeaseSet not stored");
    }
    b.lookup_leaseset(bob_a_hash).unwrap();
    a.lookup_leaseset(bob_b_hash).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if a.get_leaseset(bob_b_hash).unwrap().is_some()
            && b.get_leaseset(bob_a_hash).unwrap().is_some()
            && !a.lookup_pending(ghosts_i2p_core::wire::RouterHash::from_bytes(
                *bob_b_hash.as_bytes(),
            ))
            && !b.lookup_pending(ghosts_i2p_core::wire::RouterHash::from_bytes(
                *bob_a_hash.as_bytes(),
            ))
        {
            break;
        }
        assert!(Instant::now() < deadline, "BOB LeaseSet lookup timed out");
    }

    a.address_book_mut()
        .insert_local("bob.i2p", &public_b)
        .unwrap();
    let lookup = bob_command_exchange(
        &mut [&mut a, &mut b, &mut x],
        a_bob,
        vec![
            "lookup bob.i2p".to_owned(),
            "lookuplocal bob.i2p".to_owned(),
            "ping bob.i2p".to_owned(),
        ],
    )
    .unwrap();
    assert_eq!(lookup[0], format!("OK {}", public_b));
    assert_eq!(lookup[1], format!("OK {}", public_b));
    assert!(lookup[2].starts_with("OK pong from "), "{lookup:?}");
    let (tx, rx) = mpsc::channel();
    let target = public_b.clone();
    thread::spawn(move || {
        let result = (|| -> Result<Vec<u8>, String> {
            let mut stream =
                StdTcpStream::connect(("127.0.0.1", a_in_port)).map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            stream
                .write_all(format!("{target}\n").as_bytes())
                .map_err(|e| e.to_string())?;
            stream.write_all(b"bob stream").map_err(|e| e.to_string())?;
            let mut echoed = [0u8; 10];
            stream.read_exact(&mut echoed).map_err(|e| e.to_string())?;
            Ok(echoed.to_vec())
        })();
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(25);
    let answer = loop {
        a.poll_once(Duration::from_millis(2)).unwrap();
        b.poll_once(Duration::from_millis(2)).unwrap();
        x.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(
            Instant::now() < deadline,
            "BOB standard tunnel relay timed out"
        );
    };
    assert_eq!(answer.unwrap(), b"bob stream");
    echo_thread.join().unwrap();
    a.shutdown();
    b.shutdown();
    x.shutdown();
}

#[test]
fn live_bob_proxy_tunnel_and_command_lifecycle() {
    use std::{
        io::{Read, Write},
        net::{TcpListener as StdTcpListener, TcpStream as StdTcpStream},
        sync::mpsc,
        thread,
    };
    let tmp = Fixture::new();
    let mut node = live_node(&tmp, "bob-proxy", 2);
    let bob = node
        .enable_bob(SocketAddr::from(([127, 0, 0, 1], 0)))
        .unwrap();
    let port = {
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let replies = bob_command_exchange(
        &mut [&mut node],
        bob,
        vec![
            "setnick px".to_owned(),
            "newkeys".to_owned(),
            "settunneltype socks".to_owned(),
            "inhost 127.0.0.1".to_owned(),
            format!("inport {port}"),
            "start".to_owned(),
            "status px".to_owned(),
        ],
    )
    .unwrap();
    assert_eq!(replies[5], "OK Tunnel starting");
    assert!(replies[6].contains("PROXYTYPE: SOCKS"), "{replies:?}");
    assert!(replies[6].contains("PROXYSTART: true"), "{replies:?}");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let result = (|| -> Result<[u8; 2], String> {
            let mut stream =
                StdTcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            stream.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).map_err(|e| e.to_string())?;
            Ok(reply)
        })();
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    let greeting = loop {
        node.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(Instant::now() < deadline, "BOB proxy greeting timed out");
    };
    assert_eq!(greeting.unwrap(), [5, 0]);
    let replies = bob_command_exchange(
        &mut [&mut node],
        bob,
        vec![
            "getnick px".to_owned(),
            "stop".to_owned(),
            "status px".to_owned(),
            "clear".to_owned(),
            "list".to_owned(),
        ],
    )
    .unwrap();
    assert!(
        replies[0].starts_with("OK Nickname set to px"),
        "{replies:?}"
    );
    assert_eq!(replies[1], "OK Tunnel stopping");
    assert!(replies[2].contains("PROXYSTART: false"), "{replies:?}");
    assert_eq!(replies[3], "OK cleared");
    assert_eq!(replies[4], "OK Listing done");
    node.shutdown();
}

#[test]
fn live_yggdrasil_mesh_address_coexists_with_clearnet_ntcp2() {
    use ghosts_i2p_protocol::router_info::{RouterInfo, Transport};
    let tmp = Fixture::new();
    let config = RouterConfig {
        network_id: 2,
        meshnets_yggdrasil: true,
        meshnets_yggaddress: Some("324:71e:281a:9ed3::ace".parse().unwrap()),
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "ygg-mesh").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let node = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let descriptor = node.descriptor().to_vec();
    let info = RouterInfo::parse(&descriptor).unwrap();
    let hosts: Vec<&str> = info
        .addresses()
        .iter()
        .filter(|address| address.transport == Transport::Ntcp2)
        .filter_map(|address| address.options.get("host").copied())
        .collect();
    assert!(hosts.contains(&"8.8.8.8"), "{hosts:?}");
    assert!(hosts.contains(&"324:71e:281a:9ed3::ace"), "{hosts:?}");
    let now = SystemClock::default().wall().unwrap();
    for address in info.addresses() {
        assert!(
            address.check_with_reserved_policy(now, true).is_ok(),
            "mesh address failed validation: {:?}",
            address.options.get("host")
        );
    }
    node.shutdown();

    // A mesh-only advertised router publishes the configured mesh address even
    // without a clearnet --advertise value.
    let config = RouterConfig {
        network_id: 2,
        meshnets_yggdrasil: true,
        meshnets_yggaddress: Some("301:65b9:c7cd:9a36::1".parse().unwrap()),
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "ygg-only").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let node = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let descriptor = node.descriptor().to_vec();
    let info = RouterInfo::parse(&descriptor).unwrap();
    let mesh = info
        .addresses()
        .iter()
        .find(|address| {
            address.transport == Transport::Ntcp2
                && address.options.get("host").copied() == Some("301:65b9:c7cd:9a36::1")
        })
        .expect("mesh NTCP2 address");
    assert!(
        mesh.check_with_reserved_policy(SystemClock::default().wall().unwrap(), true)
            .is_ok()
    );
    node.shutdown();
}

#[test]
fn live_post_quantum_ntcp2_and_ssu2_loopback_handshakes() {
    let tmp = Fixture::new();
    let make = |name: &str, ssu2_last: u8| {
        let config = RouterConfig {
            network_id: 2,
            ntcp2_version: 4,
            ssu2_version: 4,
            ..test_config()
        };
        let router = ghosts_i2p::router::Router::initialize(
            DataDir::create(tmp.path(), name).unwrap(),
            &config,
            SystemClock::default().wall().unwrap(),
        )
        .unwrap();
        LiveNode::new(
            router,
            &config,
            LiveSettings {
                listen: SocketAddr::from(([127, 0, 0, 1], 0)),
                advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
                ssu2_listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                ssu2_mtu4: Some(1400),
                ssu2_advertised: Some(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(8, 8, 4, ssu2_last)),
                    0,
                )),
                ..LiveSettings::default()
            },
            None,
        )
        .unwrap()
    };
    // NTCP2 version 4 (ML-KEM-768) over real loopback TCP.
    let mut a = make("pq-ntcp-a", 51);
    let mut b = make("pq-ntcp-b", 52);
    let a_id = a.identity();
    let b_id = b.identity();
    a.connect(b.descriptor().to_vec(), b.listener_addr())
        .unwrap();
    drive(&mut a, &mut b, Duration::from_secs(10), |a, b| {
        a.established_peers().contains(&b_id) && b.established_peers().contains(&a_id)
    });
    a.send_data(b_id, MessageId::new(402), b"pq ntcp2 data")
        .unwrap();
    let mut got = Vec::new();
    drive(&mut a, &mut b, Duration::from_secs(10), |_, b| {
        got.extend(b.take_received());
        !got.is_empty()
    });
    assert!(got.iter().any(|message| message.kind == Kind::Data
        && message.peer == a_id
        && message.id == MessageId::new(402)));
    a.shutdown();
    b.shutdown();

    // SSU2 version 4 (ML-KEM-768) over real loopback UDP.
    let mut a = make("pq-ssu2-a", 53);
    let mut b = make("pq-ssu2-b", 54);
    let a_id = a.identity();
    let b_id = b.identity();
    connect_pair_ssu2(&mut a, &mut b, b_id, a_id);
    a.send_data(b_id, MessageId::new(403), b"pq ssu2 data")
        .unwrap();
    let mut got = Vec::new();
    drive(&mut a, &mut b, Duration::from_secs(10), |_, b| {
        got.extend(b.take_received());
        got.iter().any(|message| message.kind == Kind::Data)
    });
    let message = got
        .into_iter()
        .find(|message| message.kind == Kind::Data)
        .unwrap();
    assert_eq!(message.peer, a_id);
    assert_eq!(message.id, MessageId::new(403));
    assert_eq!(&message.payload[4..], b"pq ssu2 data");
}

#[test]
fn live_node_edits_tunconf_sections_and_preserves_existing_content() {
    use std::{
        io::{Read, Write},
        os::unix::net::{UnixListener, UnixStream},
    };
    fn call(node: &mut LiveNode, socket: &std::path::Path, request: &str) -> String {
        let mut stream = UnixStream::connect(socket).unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        stream.write_all(b"\n").unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        stream.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut out = Vec::new();
        loop {
            node.poll_once(Duration::from_millis(5)).unwrap();
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("tunnel config control read failed: {error}"),
            }
            assert!(Instant::now() < deadline, "tunnel config control timed out");
        }
        String::from_utf8(out).unwrap()
    }
    let tmp = Fixture::new();
    let tun_path = tmp.path().join("tunnels.conf");
    std::fs::write(
        &tun_path,
        "# keep this comment\n[existing]\ntype=client\nport=16668\ndestination=example.i2p\ndestinationport=80\nlatency.min=50\n\n[Torrents]\ntype=torrents\ntorrentsdir=/srv/torrents\n",
    )
    .unwrap();
    let config = RouterConfig {
        network_id: 2,
        tun_conf: Some(tun_path.clone()),
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), "tunconf-edit").unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut node = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0)),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap();
    let socket = tmp.path().join("tunconf-edit.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    node.attach_control_socket(listener).unwrap();
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":1,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(
        snapshot.contains(r#""TunnelConfig":{"Configured":true"#),
        "{snapshot}"
    );
    assert!(
        snapshot.contains(r#""name":"existing","kind":"client""#),
        "{snapshot}"
    );
    assert!(
        snapshot.contains(r#""name":"Torrents","kind":"torrents""#),
        "{snapshot}"
    );
    assert!(
        snapshot.contains(r#""summary":"torrents section (managed separately)""#),
        "{snapshot}"
    );

    let add = call(
        &mut node,
        &socket,
        r#"{"id":2,"method":"TunnelConfig","params":{"Action":"add","Name":"web","Kind":"client","Address":"127.0.0.1","ListenPort":16669,"Endpoint":"web.i2p","EndpointPort":8080,"Keys":"","InboundLength":2,"OutboundLength":4,"InboundQuantity":3,"OutboundQuantity":6,"Profile":2,"MaxWindow":256,"CloseIdleMs":5000,"NewDestOnResume":true,"Extra":"latency.max=500"}}"#,
    );
    assert!(add.contains(r#""Accepted":true"#), "{add}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let text = std::fs::read_to_string(&tun_path).unwrap();
    for expected in [
        "# keep this comment",
        "[existing]",
        "latency.min=50",
        "[Torrents]",
        "torrentsdir=/srv/torrents",
        "[web]",
        "type=client",
        "destination=web.i2p",
        "port=16669",
        "destinationport=8080",
        "keys=transient",
        "i2cp.closeIdleTime=5000",
        "i2cp.newDestOnResume=true",
        "inbound.length=2",
        "outbound.length=4",
        "inbound.quantity=3",
        "outbound.quantity=6",
        "i2p.streaming.profile=2",
        "i2p.streaming.maxWindowSize=256",
        "latency.max=500",
    ] {
        assert!(text.contains(expected), "missing {expected} in {text}");
    }
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":3,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(
        snapshot.contains(
            r#""name":"web","kind":"client","summary":"client 127.0.0.1:16669 -> web.i2p:8080 keys=transient hops=2/4 qty=3/6 profile=2 window=256 idle=5000ms newDest=true""#
        ),
        "{snapshot}"
    );
    assert!(snapshot.contains(r#""LastOk":true"#), "{snapshot}");
    assert!(
        snapshot.contains(r#""LastMessage":"tunnel section web added; restart required""#),
        "{snapshot}"
    );

    let peer = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    let add_server = format!(
        r#"{{"id":4,"method":"TunnelConfig","params":{{"Action":"add","Name":"srv","Kind":"server","Address":"127.0.0.1","ListenPort":9001,"Endpoint":"127.0.0.1","EndpointPort":8080,"Keys":"server.keys","AccessList":["{peer}"]}}}}"#
    );
    let add_server = call(&mut node, &socket, &add_server);
    assert!(add_server.contains(r#""Accepted":true"#), "{add_server}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let text = std::fs::read_to_string(&tun_path).unwrap();
    for expected in [
        "[srv]",
        "type=server",
        "host=127.0.0.1",
        "port=8080",
        "inport=9001",
        "keys=server.keys",
        "accesslist=AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
    ] {
        assert!(text.contains(expected), "missing {expected} in {text}");
    }

    let update_server = call(
        &mut node,
        &socket,
        r#"{"id":5,"method":"TunnelConfig","params":{"Action":"update","Name":"srv","Kind":"server","Address":"127.0.0.1","ListenPort":9002,"Endpoint":"127.0.0.1","EndpointPort":8081,"Keys":"","AccessList":[]}}"#,
    );
    assert!(
        update_server.contains(r#""Accepted":true"#),
        "{update_server}"
    );
    node.poll_once(Duration::from_millis(5)).unwrap();
    let text = std::fs::read_to_string(&tun_path).unwrap();
    assert!(text.contains("inport=9002"), "{text}");
    assert!(text.contains("port=8081"), "{text}");
    assert!(text.contains("keys=server.keys"), "{text}");
    assert!(!text.contains("accesslist="), "{text}");
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":6,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(snapshot.contains(r#""LastOk":true"#), "{snapshot}");
    assert!(
        snapshot.contains(r#""LastMessage":"tunnel section srv updated; restart required""#),
        "{snapshot}"
    );

    let kind_change = call(
        &mut node,
        &socket,
        r#"{"id":7,"method":"TunnelConfig","params":{"Action":"update","Name":"web","Kind":"server","ListenPort":9003,"Endpoint":"127.0.0.1","EndpointPort":9004,"Keys":"server.keys"}}"#,
    );
    assert!(kind_change.contains(r#""Accepted":true"#), "{kind_change}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":8,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(snapshot.contains(r#""LastOk":false"#), "{snapshot}");
    assert!(
        snapshot.contains("cannot change tunnel section kind; remove and add"),
        "{snapshot}"
    );
    let text = std::fs::read_to_string(&tun_path).unwrap();
    assert!(text.contains("destination=web.i2p"), "{text}");

    let remove = call(
        &mut node,
        &socket,
        r#"{"id":9,"method":"TunnelConfig","params":{"Action":"remove","Name":"web"}}"#,
    );
    assert!(remove.contains(r#""Accepted":true"#), "{remove}");
    node.poll_once(Duration::from_millis(5)).unwrap();
    let text = std::fs::read_to_string(&tun_path).unwrap();
    assert!(!text.contains("[web]"), "{text}");
    assert!(text.contains("# keep this comment"), "{text}");
    assert!(text.contains("[existing]"), "{text}");
    assert!(text.contains("[Torrents]"), "{text}");
    assert!(text.contains("[srv]"), "{text}");
    let snapshot = call(
        &mut node,
        &socket,
        r#"{"id":10,"method":"StateSnapshot","params":{}}"#,
    );
    assert!(snapshot.contains(r#""LastOk":true"#), "{snapshot}");
    assert!(
        snapshot.contains(r#""LastMessage":"tunnel section web removed; restart required""#),
        "{snapshot}"
    );
    assert!(!snapshot.contains(r#""name":"web""#), "{snapshot}");
    node.shutdown();
}
