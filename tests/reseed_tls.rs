#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use ghosts::reseed_tls::TlsReseedTransport;
use ghosts_netdb::reseed::{ReseedTransport, pem_certificate_der};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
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
                "/CN=Ghosts-Ref-CA",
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
                "/CN=Ghosts-Ref-CA",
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
                "/CN=Ghosts-Ref-CA",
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

fn transport_for(ca_crt: &Path) -> TlsReseedTransport {
    let pem = std::fs::read_to_string(ca_crt).unwrap();
    let der = pem_certificate_der(&pem).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(der)).unwrap();
    TlsReseedTransport::with_roots(roots).unwrap()
}

fn assert_https_interop(key_kind: &str, tls12: bool) {
    let dir = std::env::current_dir().unwrap().join(format!(
        "target/ghosts-tls-ref-{key_kind}-{}",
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
    if std::env::var_os("GHOSTS_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    assert_https_interop("rsa", false);
}

#[test]
fn tls_reseed_transport_local_openssl_ed25519_interop() {
    if std::env::var_os("GHOSTS_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    assert_https_interop("ed25519", false);
}

#[test]
fn tls_reseed_transport_local_openssl_ecdsa_p256_interop() {
    if std::env::var_os("GHOSTS_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    assert_https_interop("ecdsa-p256", false);
}

#[test]
fn tls_reseed_transport_local_openssl_ecdsa_p384_interop() {
    if std::env::var_os("GHOSTS_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    assert_https_interop("ecdsa-p384", false);
}

#[test]
fn tls_reseed_transport_local_openssl_ecdsa_p521_interop() {
    if std::env::var_os("GHOSTS_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    assert_https_interop("ecdsa-p521", false);
}

#[test]
fn tls_reseed_transport_local_openssl_tls12_rsa_interop() {
    if std::env::var_os("GHOSTS_RUN_REFERENCE_TESTS").is_none() {
        return;
    }
    assert_https_interop("rsa", true);
}
