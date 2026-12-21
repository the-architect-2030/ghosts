#![cfg(target_os = "linux")]
use ghosts_i2p::reseed_tls::{TlsReseedTransport, server_config_from_pem};
use ghosts_i2p_netdb::reseed::{ReseedTransport, pem_certificate_der};
use rustls::pki_types::CertificateDer;
use rustls::{RootCertStore, ServerConnection, StreamOwned};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run(args: &[&str]) {
    let status = Command::new("openssl")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run openssl");
    assert!(status.success(), "openssl {args:?} failed");
}

fn write_ca_and_leaf(dir: &Path, key_kind: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let key = dir.join("server.key");
    let csr = dir.join("server.csr");
    let crt = dir.join("server.crt");
    let ext = dir.join("ext.cnf");
    std::fs::write(&ext, "subjectAltName=IP:127.0.0.1\n").unwrap();
    let digest = match key_kind {
        "rsa" | "ed25519" | "ecdsa-p256" => "sha256",
        "ecdsa-p384" => "sha384",
        "ecdsa-p521" => "sha512",
        other => panic!("unknown key kind {other}"),
    };
    match key_kind {
        "rsa" => {
            run(&[
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                ca_key.to_str().unwrap(),
                "-out",
                ca_crt.to_str().unwrap(),
                "-days",
                "2",
                "-subj",
                "/CN=Ghosts-I2P-Ref-CA",
            ]);
            run(&[
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                key.to_str().unwrap(),
                "-out",
                csr.to_str().unwrap(),
                "-subj",
                "/CN=127.0.0.1",
            ]);
        }
        "ed25519" => {
            run(&[
                "genpkey",
                "-algorithm",
                "ED25519",
                "-out",
                ca_key.to_str().unwrap(),
            ]);
            run(&[
                "req",
                "-x509",
                "-new",
                "-key",
                ca_key.to_str().unwrap(),
                "-out",
                ca_crt.to_str().unwrap(),
                "-days",
                "2",
                "-subj",
                "/CN=Ghosts-I2P-Ref-CA",
            ]);
            run(&[
                "genpkey",
                "-algorithm",
                "ED25519",
                "-out",
                key.to_str().unwrap(),
            ]);
            run(&[
                "req",
                "-new",
                "-key",
                key.to_str().unwrap(),
                "-out",
                csr.to_str().unwrap(),
                "-subj",
                "/CN=127.0.0.1",
            ]);
        }
        "ecdsa-p256" | "ecdsa-p384" | "ecdsa-p521" => {
            let curve = match key_kind {
                "ecdsa-p256" => "prime256v1",
                "ecdsa-p384" => "secp384r1",
                _ => "secp521r1",
            };
            run(&[
                "ecparam",
                "-name",
                curve,
                "-genkey",
                "-noout",
                "-out",
                ca_key.to_str().unwrap(),
            ]);
            let md_flag = format!("-{digest}");
            run(&[
                "req",
                "-x509",
                "-new",
                "-key",
                ca_key.to_str().unwrap(),
                "-out",
                ca_crt.to_str().unwrap(),
                "-days",
                "2",
                "-subj",
                "/CN=Ghosts-I2P-Ref-CA",
                &md_flag,
            ]);
            run(&[
                "ecparam",
                "-name",
                curve,
                "-genkey",
                "-noout",
                "-out",
                key.to_str().unwrap(),
            ]);
            run(&[
                "req",
                "-new",
                "-key",
                key.to_str().unwrap(),
                "-out",
                csr.to_str().unwrap(),
                "-subj",
                "/CN=127.0.0.1",
            ]);
        }
        other => panic!("unknown key kind {other}"),
    }
    let md_flag = format!("-{digest}");
    run(&[
        "x509",
        "-req",
        "-in",
        csr.to_str().unwrap(),
        "-CA",
        ca_crt.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        crt.to_str().unwrap(),
        "-days",
        "2",
        &md_flag,
        "-extfile",
        ext.to_str().unwrap(),
    ]);
    (ca_crt, crt)
}

fn start_server(crt: &Path, key: &Path, tls12: bool) -> (u16, Server) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let version = if tls12 { "-tls1_2" } else { "-tls1_3" };
    let cipher_arg = if tls12 { "-cipher" } else { "-ciphersuites" };
    let cipher = if tls12 {
        "ECDHE-RSA-CHACHA20-POLY1305"
    } else {
        "TLS_CHACHA20_POLY1305_SHA256"
    };
    let server = Command::new("openssl")
        .args([
            "s_server",
            version,
            cipher_arg,
            cipher,
            "-groups",
            "X25519",
            "-accept",
            &format!("127.0.0.1:{port}"),
            "-cert",
            crt.to_str().unwrap(),
            "-key",
            key.to_str().unwrap(),
            "-www",
            "-quiet",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start openssl s_server");
    let guard = Server(server);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "openssl s_server did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    (port, guard)
}

fn spawn_test_https_server() -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = server_config_from_pem(
        include_str!("fixtures/control_tls_ed25519_chain.crt"),
        include_str!("fixtures/control_tls_ed25519.key"),
    )
    .unwrap();
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let connection = ServerConnection::new(config).unwrap();
        let mut tls = StreamOwned::new(connection, stream);
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let n = tls.read(&mut buffer).unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buffer[..n]);
            assert!(request.len() <= 8192);
        }
        assert!(
            String::from_utf8_lossy(&request).starts_with("GET /seed HTTP/1.1"),
            "{:?}",
            String::from_utf8_lossy(&request)
        );
        tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .unwrap();
        tls.flush().unwrap();
        tls.conn.send_close_notify();
        let _ = tls.flush();
    });
    (port, handle)
}

fn pipe_tunnel(client: TcpStream, upstream: TcpStream) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(5)));
    let (mut client_read, mut upstream_write) =
        (client.try_clone().unwrap(), upstream.try_clone().unwrap());
    let mut upstream_read = upstream;
    let mut client_write = client;
    let forward = thread::spawn(move || {
        let _ = std::io::copy(&mut client_read, &mut upstream_write);
        let _ = upstream_write.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut upstream_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Write);
    let _ = forward.join();
}

fn spawn_http_connect_proxy(target: SocketAddr) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        let mut buffer = [0u8; 512];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let n = client.read(&mut buffer).unwrap();
            assert!(n > 0);
            request.extend_from_slice(&buffer[..n]);
            assert!(request.len() <= 8192);
        }
        let head = String::from_utf8(request).unwrap();
        assert!(head.starts_with("CONNECT 127.0.0.1:"), "{head}");
        let upstream = TcpStream::connect(target).unwrap();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .unwrap();
        pipe_tunnel(client, upstream);
    });
    (port, handle)
}

fn spawn_socks5_proxy(target: SocketAddr) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut greeting = [0u8; 3];
        client.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        client.write_all(&[5, 0]).unwrap();
        let mut head = [0u8; 4];
        client.read_exact(&mut head).unwrap();
        assert_eq!(&head[..3], &[5, 1, 0]);
        let discard_len = match head[3] {
            1 => 4 + 2,
            4 => 16 + 2,
            3 => {
                let mut len = [0u8; 1];
                client.read_exact(&mut len).unwrap();
                usize::from(len[0]) + 2
            }
            other => panic!("unexpected SOCKS address type {other}"),
        };
        let mut discard = vec![0u8; discard_len];
        client.read_exact(&mut discard).unwrap();
        let upstream = TcpStream::connect(target).unwrap();
        client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).unwrap();
        pipe_tunnel(client, upstream);
    });
    (port, handle)
}

#[test]
fn reseed_tls_transport_uses_http_connect_and_socks5_proxies() {
    for kind in ["http", "socks5"] {
        let (server_port, server) = spawn_test_https_server();
        let target = SocketAddr::from(([127, 0, 0, 1], server_port));
        let (proxy_port, proxy) = if kind == "http" {
            spawn_http_connect_proxy(target)
        } else {
            spawn_socks5_proxy(target)
        };
        let der = pem_certificate_der(include_str!("fixtures/control_tls_ed25519_ca.crt")).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(der)).unwrap();
        let proxy_url = format!("{kind}://127.0.0.1:{proxy_port}");
        let mut transport =
            TlsReseedTransport::with_roots_and_proxy(roots, Some(&proxy_url)).unwrap();
        let response = transport.get("127.0.0.1", server_port, "/seed").unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
        drop(transport);
        server.join().unwrap();
        proxy.join().unwrap();
    }
    let empty = || {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                pem_certificate_der(include_str!("fixtures/control_tls_ed25519_ca.crt")).unwrap(),
            ))
            .unwrap();
        roots
    };
    for bad in [
        "ftp://127.0.0.1:21",
        "http://",
        "http://127.0.0.1/path",
        "http://127.0.0.1:8080?x=1",
        "socks://user:pass@127.0.0.1:1080",
        "not-a-url",
    ] {
        assert!(
            TlsReseedTransport::with_roots_and_proxy(empty(), Some(bad)).is_err(),
            "{bad}"
        );
    }
}

fn transport_for(ca_crt: &Path) -> TlsReseedTransport {
    let pem = std::fs::read_to_string(ca_crt).unwrap();
    let der = pem_certificate_der(&pem).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(der)).unwrap();
    TlsReseedTransport::with_roots(roots).unwrap()
}

fn assert_https_interop(key_kind: &str, tls12: bool) {
    let dir = std::env::current_dir().unwrap().join(format!(
        "target/ghosts-i2p-tls-ref-{key_kind}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (ca_crt, crt) = write_ca_and_leaf(&dir, key_kind);
    let key = dir.join("server.key");
    let (port, _guard) = start_server(&crt, &key, tls12);

    let mut transport = transport_for(&ca_crt);
    let response = transport.get("127.0.0.1", port, "/").unwrap();
    assert_eq!(response.status, 200);
    assert!(String::from_utf8_lossy(&response.body).contains("s_server"));

    // An untrusted root must fail closed instead of skipping verification.
    let mut untrusted = TlsReseedTransport::with_roots(RootCertStore::empty()).unwrap();
    assert!(untrusted.get("127.0.0.1", port, "/").is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tls_reseed_transport_local_openssl_rsa_interop() {
    if std::env::var_os("GHOSTS_I2P_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    assert_https_interop("rsa", false);
}

#[test]
fn tls_reseed_transport_local_openssl_ed25519_interop() {
    if std::env::var_os("GHOSTS_I2P_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    assert_https_interop("ed25519", false);
}

#[test]
fn tls_reseed_transport_local_openssl_ecdsa_p256_interop() {
    if std::env::var_os("GHOSTS_I2P_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    assert_https_interop("ecdsa-p256", false);
}

#[test]
fn tls_reseed_transport_local_openssl_ecdsa_p384_interop() {
    if std::env::var_os("GHOSTS_I2P_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    assert_https_interop("ecdsa-p384", false);
}

#[test]
fn tls_reseed_transport_local_openssl_ecdsa_p521_interop() {
    if std::env::var_os("GHOSTS_I2P_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    assert_https_interop("ecdsa-p521", false);
}

#[test]
fn tls_reseed_transport_local_openssl_tls12_rsa_interop() {
    if std::env::var_os("GHOSTS_I2P_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    assert_https_interop("rsa", true);
}

#[test]
fn yggdrasil_reseed_transport_rejects_non_mesh_and_invalid_urls() {
    use ghosts_i2p::reseed_tls::YggdrasilReseedTransport;
    use ghosts_i2p_netdb::reseed::{FetchPolicy, ReseedError, ReseedTransport};
    let mut transport = YggdrasilReseedTransport;
    assert_eq!(
        transport
            .get("2001:db8::1", 80, "/i2pseeds.su3")
            .unwrap_err(),
        ReseedError::Url
    );
    assert_eq!(
        transport.get("324::1", 0, "/i2pseeds.su3").unwrap_err(),
        ReseedError::Url
    );
    assert_eq!(
        ghosts_i2p::reseed_tls::fetch_yggdrasil_su3_verified(
            "http://[2001:db8::1]/",
            &FetchPolicy::default()
        )
        .unwrap_err(),
        ReseedError::Url
    );
}
