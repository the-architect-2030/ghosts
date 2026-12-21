#![cfg(target_os = "linux")]
//! Opt-in local-loopback reference interoperability test against /usr/bin/i2pd.
//! Run inside an isolated network namespace with 8.8.8.8 assigned to loopback:
//! `unshare -rn sh -c 'ip link set lo up; ip addr add 8.8.8.8/32 dev lo; GHOSTS_I2P_RUN_REFERENCE_TESTS=1 cargo test --offline --test reference_i2pd -- --nocapture'`
use ghosts_i2p::live::{LiveNode, LiveSettings};
use ghosts_i2p_core::{
    config::RouterConfig,
    storage::DataDir,
    time::{Clock, SystemClock},
    wire::MessageId,
};
use ghosts_i2p_protocol::router_info::RouterInfo;
use std::{
    net::{SocketAddr, TcpListener, UdpSocket},
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct I2pd {
    child: Child,
    dir: PathBuf,
    ntcp: u16,
    ssu2: u16,
}
impl Drop for I2pd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
fn free_tcp() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}
fn free_udp() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}
fn start_i2pd() -> I2pd {
    let dir = std::env::temp_dir().join(format!("ghosts-i2p-ref-i2pd-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ntcp = free_tcp();
    let ssu2 = free_udp();
    let conf = format!(
        "netid = 2\nreservedrange = false\nhost = 8.8.8.8\naddress4 = 8.8.8.8\nipv4 = true\nipv6 = false\nnat = true\nnotransit = true\nloglevel = warn\nlog = stdout\nport = {ntcp}\n[ntcp2]\nenabled = true\npublished = true\nport = {ntcp}\nversion = 2\n[ssu2]\nenabled = true\npublished = true\nport = {ssu2}\nversion = 2\n[reseed]\nverify = false\nthreshold = 1000\nurls =\nyggurls =\n[http]\nenabled = false\n[httpproxy]\nenabled = false\n[socksproxy]\nenabled = false\n[sam]\nenabled = false\n[i2cp]\nenabled = false\n"
    );
    let conf_path = dir.join("i2pd.conf");
    std::fs::write(&conf_path, conf).unwrap();
    let child = Command::new("/usr/bin/i2pd")
        .arg(format!("--datadir={}", dir.display()))
        .arg(format!("--conf={}", conf_path.display()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    I2pd {
        child,
        dir,
        ntcp,
        ssu2,
    }
}

fn make_node(tmp: &std::path::Path, name: &str) -> LiveNode {
    let config = RouterConfig {
        network_id: 2,
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp, name).unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([8, 8, 8, 8], 0)),
            advertised: Some(SocketAddr::from(([8, 8, 8, 8], 0))),
            ssu2_listen: Some(SocketAddr::from(([8, 8, 8, 8], 0))),
            ssu2_advertised: Some(SocketAddr::from(([8, 8, 8, 8], 0))),
            ..LiveSettings::default()
        },
        None,
    )
    .unwrap()
}

fn test_config() -> RouterConfig {
    RouterConfig {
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

#[test]
fn reference_i2pd_local_loopback_interop() {
    if std::env::var_os("GHOSTS_I2P_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    let i2pd = start_i2pd();
    let ri = i2pd.dir.join("router.info");
    let deadline = Instant::now() + Duration::from_secs(10);
    let record = loop {
        if let Ok(bytes) = std::fs::read(&ri)
            && !bytes.is_empty()
        {
            break bytes;
        }
        assert!(Instant::now() < deadline, "i2pd router.info missing");
        std::thread::sleep(Duration::from_millis(50));
    };
    let info = RouterInfo::parse(&record).unwrap();
    let now = SystemClock::default().wall().unwrap();
    for address in info.addresses() {
        assert!(
            address.check(now).is_ok(),
            "invalid i2pd address: {:?}",
            address.transport
        );
    }
    let (identity, _) = ghosts_i2p_protocol::identity::IdentityEx::from_bytes(&record).unwrap();
    let peer = ghosts_i2p_core::wire::RouterHash::from_bytes(*identity.ident_hash().as_bytes());
    let tmp = std::env::current_dir()
        .unwrap()
        .join(format!("target/ghosts-i2p-ref-node-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(&tmp).unwrap();
    }

    // NTCP2 interop: connect, complete XK handshake, send Data, stay connected.
    let mut ntcp = make_node(&tmp, "ntcp");
    ntcp.connect(record.clone(), SocketAddr::from(([8, 8, 8, 8], i2pd.ntcp)))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        ntcp.poll_once(Duration::from_millis(5)).unwrap();
        if ntcp.established_peers().contains(&peer) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "NTCP2 interop handshake timed out"
        );
    }
    ntcp.send_data(peer, MessageId::new(500), b"ghosts-i2p to i2pd")
        .unwrap();
    for _ in 0..40 {
        ntcp.poll_once(Duration::from_millis(5)).unwrap();
    }
    assert!(
        ntcp.established_peers().contains(&peer),
        "i2pd terminated NTCP2 session"
    );
    ntcp.shutdown();

    // SSU2 interop: connect, Retry/Created/Confirmed handshake, send Data,
    // reserve relay tag, and verify path challenge/response.
    let mut ssu2 = make_node(&tmp, "ssu2");
    assert_eq!(
        ssu2.connect_ssu2(record, SocketAddr::from(([8, 8, 8, 8], i2pd.ssu2)))
            .unwrap(),
        peer
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        ssu2.poll_once(Duration::from_millis(5)).unwrap();
        if ssu2.established_peers().contains(&peer) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "SSU2 interop handshake timed out"
        );
    }
    ssu2.send_data(peer, MessageId::new(501), b"ghosts-i2p ssu2 to i2pd")
        .unwrap();
    for _ in 0..40 {
        ssu2.poll_once(Duration::from_millis(5)).unwrap();
    }
    assert!(
        ssu2.established_peers().contains(&peer),
        "i2pd terminated SSU2 session"
    );

    // PeerTest msg1 to i2pd Bob with no Charlie available must return msg4
    // with the reference NoCharlieAvailable code (2).
    let peer_test_nonce = ssu2.start_ssu2_peer_test(&peer).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let peer_test_code = loop {
        ssu2.poll_once(Duration::from_millis(5)).unwrap();
        if let Some((nonce, code)) = ssu2.ssu2_last_peer_test_result() {
            assert_eq!(nonce, peer_test_nonce);
            break code;
        }
        assert!(
            Instant::now() < deadline,
            "i2pd PeerTest error response timed out"
        );
    };
    assert_eq!(peer_test_code, 2);

    // RelayRequest for an unknown relay tag must return RelayResponse code 5
    // (BobRelayTagNotFound) from i2pd.
    let relay_nonce = ssu2
        .start_ssu2_relay(
            &peer,
            &ghosts_i2p_core::wire::RouterHash::from_bytes([9; 32]),
            1,
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let relay_code = loop {
        ssu2.poll_once(Duration::from_millis(5)).unwrap();
        if let Some((nonce, code, _)) = ssu2.ssu2_last_relay_response() {
            assert_eq!(nonce, relay_nonce);
            break code;
        }
        assert!(Instant::now() < deadline, "i2pd RelayResponse timed out");
    };
    assert_eq!(relay_code, 5);
    ssu2.shutdown();
    let _ = std::fs::remove_dir_all(&tmp);
}
