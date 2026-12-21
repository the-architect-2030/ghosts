#![cfg(target_os = "linux")]
#[path = "../crates/ghosts-i2p-core/tests/support/storage_fixture.rs"]
mod support;
use ghosts_i2p::control::Control;
use ghosts_i2p::live::{LiveNode, LiveSettings};
use ghosts_i2p::reseed_tls::{crypto_provider, server_config_from_pem};
use ghosts_i2p_core::{
    config::RouterConfig,
    encoding::{Limits, format_destination},
    storage::DataDir,
    time::{Clock, SystemClock},
    wire::DestinationHash,
};
use ghosts_i2p_netdb::reseed::pem_der_blocks;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};
use support::Fixture;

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

fn client_config(cert_pem: &str) -> ClientConfig {
    let certs = pem_der_blocks(cert_pem, "CERTIFICATE").unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(certs[0].clone())).unwrap();
    ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn tls_post(addr: SocketAddr, config: ClientConfig, body: &str) -> Result<String, String> {
    let stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let name = ServerName::try_from("127.0.0.1").unwrap().to_owned();
    let connection = ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(connection, stream);
    let request = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    tls.write_all(request.as_bytes())
        .map_err(|e| e.to_string())?;
    tls.flush().map_err(|e| e.to_string())?;
    let mut response = Vec::new();
    tls.read_to_end(&mut response).map_err(|e| e.to_string())?;
    let text = String::from_utf8(response).map_err(|e| e.to_string())?;
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return Err(format!("malformed HTTP response {text:?}"));
    };
    if !head.starts_with("HTTP/1.1 200 ") {
        return Err(format!("unexpected HTTP status {head}"));
    }
    Ok(body.to_owned())
}

fn exercise_tls_control(kind: &str, cert: &str, ca: &str, key: &str) {
    assert!(server_config_from_pem("bad", "bad").is_err());
    let tmp = Fixture::new();
    let config = RouterConfig {
        network_id: 2,
        ..test_config()
    };
    let router = ghosts_i2p::router::Router::initialize(
        DataDir::create(tmp.path(), &format!("tlsctl-{kind}")).unwrap(),
        &config,
        SystemClock::default().wall().unwrap(),
    )
    .unwrap();
    let mut node = LiveNode::new(
        router,
        &config,
        LiveSettings {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: Some(SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)),
                0,
            )),
            ..LiveSettings::default()
        },
        Some(Control::new("secret")),
    )
    .unwrap();
    let local_destination = node.create_local_destination().unwrap();
    let mut b32 = [0u8; 60];
    let n = format_destination(
        &DestinationHash::from_bytes(*local_destination.as_bytes()),
        &mut b32,
        Limits {
            input: 32,
            output: 60,
        },
    )
    .unwrap();
    let destination_address = String::from_utf8(b32[..n].to_vec()).unwrap();
    let addr = node
        .enable_control_tls(SocketAddr::from(([127, 0, 0, 1], 0)), cert, key)
        .unwrap();
    assert_eq!(node.control_tls_addr(), Some(addr));
    let (tx, rx) = mpsc::channel();
    let cert_owned = ca.to_owned();
    let destination_for_client = destination_address.clone();
    thread::spawn(move || {
        let result = (|| -> Result<(String, String, String), String> {
            let auth = tls_post(
                addr,
                client_config(&cert_owned),
                r#"{"id":1,"method":"Authenticate","params":{"API":1,"Password":"secret"}}"#,
            )?;
            let token = auth
                .split(r#""Token":""#)
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .ok_or_else(|| format!("missing token in {auth}"))?
                .to_owned();
            let request =
                format!(r#"{{"id":2,"method":"RouterInfo","params":{{"Token":"{token}"}}}}"#);
            let info = tls_post(addr, client_config(&cert_owned), &request)?;
            let dest_request = format!(
                r#"{{"id":3,"method":"LocalDestinationInfo","params":{{"Token":"{token}","destination":"{destination_for_client}"}}}}"#
            );
            let dest = tls_post(addr, client_config(&cert_owned), &dest_request)?;
            Ok((auth, info, dest))
        })();
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    let answer = loop {
        node.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(Instant::now() < deadline, "TLS control timed out");
    };
    let (auth, info, dest) = answer.unwrap();
    assert!(auth.contains(r#""Token":""#), "{auth}");
    assert!(info.contains(r#""Version":"0.1.0-dev""#), "{info}");
    assert!(
        dest.contains(&format!(r#""destination":"{destination_address}""#)),
        "{dest}"
    );
    assert!(dest.contains(r#""leasesets":[]"#), "{dest}");
    assert!(dest.contains(r#""streams":[]"#), "{dest}");
    // Wrong password is rejected over the same network auth path.
    let (tx, rx) = mpsc::channel();
    let cert_owned = ca.to_owned();
    thread::spawn(move || {
        let result = tls_post(
            addr,
            client_config(&cert_owned),
            r#"{"id":3,"method":"Authenticate","params":{"API":1,"Password":"wrong"}}"#,
        );
        let _ = tx.send(result);
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    let bad = loop {
        node.poll_once(Duration::from_millis(2)).unwrap();
        if let Ok(result) = rx.try_recv() {
            break result;
        }
        assert!(Instant::now() < deadline, "TLS control auth timed out");
    };
    assert!(bad.unwrap().contains("Invalid password"));
    node.shutdown();
}

#[test]
fn configured_i2pcontrol_tls_listener_uses_config_password_and_certificate() {
    use std::{
        fs,
        net::TcpListener,
        process::{Command, Stdio},
    };
    let tmp = Fixture::new();
    let runtime = tmp.path().join("runtime");
    fs::create_dir_all(&runtime).unwrap();
    let cert_path = tmp.path().join("control.crt.pem");
    let key_path = tmp.path().join("control.key.pem");
    fs::write(
        &cert_path,
        include_str!("fixtures/control_tls_ed25519_chain.crt"),
    )
    .unwrap();
    fs::write(&key_path, include_str!("fixtures/control_tls_ed25519.key")).unwrap();
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let config_path = tmp.path().join("ghosts-i2p.conf");
    fs::write(
        &config_path,
        format!(
            "i2pcontrol.enabled=true\ni2pcontrol.address=127.0.0.1\ni2pcontrol.port={port}\ni2pcontrol.password=config-secret\ni2pcontrol.cert={}\ni2pcontrol.key={}\nreseed.urls=\nreseed.yggurls=\nhttp.enabled=false\nhttpproxy.enabled=false\nsocksproxy.enabled=false\nsam.enabled=false\nssu2.enabled=false\nupnp.enabled=false\naddressbook.defaulturl=\naddressbook.subscriptions=\n",
            cert_path.display(),
            key_path.display()
        ),
    )
    .unwrap();
    let store = tmp.path().join("live");
    let mut child = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"))
        .args([
            "--daemon-init-live",
            store.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--advertise",
            "8.8.8.8:4567",
            "--dial-peers",
            "0",
            "--config",
            config_path.to_str().unwrap(),
        ])
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("GHOSTS_I2P_CONTROL_SOCKET", &runtime)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let ca = include_str!("fixtures/control_tls_ed25519_ca.crt");
    let deadline = Instant::now() + Duration::from_secs(15);
    let auth_body = loop {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("daemon exited before configured I2PControl listener: {status:?}");
        }
        match tls_post(
            addr,
            client_config(ca),
            r#"{"id":1,"method":"Authenticate","params":{"API":1,"Password":"config-secret"}}"#,
        ) {
            Ok(body) => break body,
            Err(_) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(error) => panic!("configured I2PControl TLS listener did not start: {error}"),
        }
    };
    assert!(auth_body.contains(r#""Token":""#), "{auth_body}");
    let bad = tls_post(
        addr,
        client_config(ca),
        r#"{"id":2,"method":"Authenticate","params":{"API":1,"Password":"wrong"}}"#,
    )
    .unwrap();
    assert!(bad.contains("Invalid password"), "{bad}");
    let control_socket = runtime.join("ghosts-i2p/control.sock");
    while !control_socket.exists() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("configured daemon did not create control socket");
        }
        thread::sleep(Duration::from_millis(20));
    }
    let stop = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"))
        .arg("--stop")
        .env("XDG_RUNTIME_DIR", &runtime)
        .env("GHOSTS_I2P_CONTROL_SOCKET", &runtime)
        .output()
        .unwrap();
    assert!(stop.status.success(), "{stop:?}");
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("configured daemon did not stop");
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success());
}

#[test]
fn local_https_i2pcontrol_accepts_ed25519_and_rsa_certificates() {
    exercise_tls_control(
        "ed25519",
        include_str!("fixtures/control_tls_ed25519_chain.crt"),
        include_str!("fixtures/control_tls_ed25519_ca.crt"),
        include_str!("fixtures/control_tls_ed25519.key"),
    );
    exercise_tls_control(
        "rsa",
        include_str!("fixtures/control_tls_rsa_chain.crt"),
        include_str!("fixtures/control_tls_rsa_ca.crt"),
        include_str!("fixtures/control_tls_rsa.key"),
    );
}
