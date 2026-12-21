use std::process::Command;

#[test]
fn default_invocation_is_honest_about_experimental_status() {
    let missing =
        std::env::temp_dir().join(format!("ghosts-i2p-status-cli-{}", std::process::id()));
    let output = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"))
        .arg("--status")
        .env("GHOSTS_I2P_CONTROL_SOCKET", &missing)
        .output()
        .expect("run ghosts-i2p --status");

    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 output");
    assert!(stdout.contains("experimental pure-Rust I2P router"));
    assert!(stdout.contains("Live NTCP2 TCP"));
    assert!(stdout.contains("No anonymity protection"));
}

#[test]
fn version_identifies_the_build() {
    let output = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"))
        .arg("--version")
        .output()
        .expect("run ghosts-i2p");

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).expect("UTF-8 output"),
        format!("ghosts-i2p {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn invalid_argument_is_an_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"))
        .arg("--start")
        .output()
        .expect("run ghosts-i2p");

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8(output.stderr)
            .expect("UTF-8 output")
            .contains("unknown argument")
    );
}

#[cfg(target_os = "linux")]
#[path = "../crates/ghosts-i2p-core/tests/support/storage_fixture.rs"]
mod support;

#[cfg(target_os = "linux")]
#[test]
fn explicit_identity_lifecycle_and_closed_failure_paths() {
    use ghosts_i2p_core::storage::DataDir;
    let tmp = support::Fixture::new();
    let path = tmp.path().join("test-store");
    let run = |flag: &str| {
        Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"))
            .arg(flag)
            .arg(&path)
            .output()
            .unwrap()
    };
    assert!(!run("--check-offline").status.success());
    assert!(!path.exists());
    let init = run("--init-offline");
    assert!(init.status.success(), "{:?}", init.stderr);
    assert_eq!(init.stdout, b"Offline identity initialized.\n");
    let record = path.join("router-state");
    let first = std::fs::read(&record).unwrap();
    assert!(!run("--init-offline").status.success());
    assert!(run("--check-offline").status.success());
    let snapshot = run("--snapshot-offline");
    assert!(snapshot.status.success());
    let json = String::from_utf8(snapshot.stdout).unwrap();
    assert!(json.starts_with("{\"loaded\":true,\"network\":2,\"bytes\":"));
    assert_eq!(json.matches(':').count(), 4);
    assert!(json.contains("\"published\":\""));
    assert!(json.len() < 90);
    assert!(!json.contains("test-store"));
    assert_eq!(std::fs::read(&record).unwrap(), first);
    let lock = DataDir::open(&path).unwrap();
    assert!(!run("--refresh-offline").status.success());
    drop(lock);
    assert!(run("--refresh-offline").status.success());
    assert!(run("--check-offline").status.success());
    std::fs::write(&record, b"bad").unwrap();
    for flag in [
        "--init-offline",
        "--check-offline",
        "--refresh-offline",
        "--snapshot-offline",
    ] {
        let out = run(flag);
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&out.stderr).contains("test-store"));
        assert_eq!(std::fs::read(&record).unwrap(), b"bad");
    }
    std::fs::remove_file(&record).unwrap();
    assert!(!run("--refresh-offline").status.success());
    assert!(!record.exists());
}

#[test]
fn offline_paths_require_explicit_unambiguous_arguments() {
    for args in [
        vec!["--init-offline"],
        vec!["--refresh-offline", "relative"],
        vec!["--check-offline", "/a/../b"],
        vec!["--init-offline", "/example", "extra"],
    ] {
        assert_eq!(
            Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"))
                .args(args)
                .output()
                .unwrap()
                .status
                .code(),
            Some(2)
        );
    }
}

#[test]
fn main_config_uses_stdin_and_redacts_errors() {
    use std::{io::Write, process::Stdio};
    let run = |input: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"))
            .arg("--check-config")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    };
    assert!(run(b"port=1234\nipv6=true").status.success());
    for bad in [
        &b"port=private-sentinel"[..],
        b"reseed.verify=false",
        b"private-sentinel=true",
    ] {
        let output = run(bad);
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-sentinel"));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn stop_command_requests_daemon_shutdown_over_local_socket() {
    use std::{
        io::{Read, Write},
        os::unix::net::UnixListener,
    };
    let base = std::env::temp_dir().join(format!("ghosts-i2p-stop-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let ghosts_i2p_dir = base.join("ghosts-i2p");
    std::fs::create_dir_all(&ghosts_i2p_dir).unwrap();
    let socket_path = ghosts_i2p_dir.join("control.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = String::new();
        stream.read_to_string(&mut request).unwrap();
        stream
            .write_all(br#"{"id":2,"result":{},"error":null}"#)
            .unwrap();
        request
    });
    let output = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"))
        .arg("--stop")
        .env("XDG_RUNTIME_DIR", &base)
        .env("GHOSTS_I2P_CONTROL_SOCKET", &base)
        .output()
        .unwrap();
    assert!(output.status.success());
    let request = server.join().unwrap();
    assert!(request.contains("RouterManager"));
    assert!(request.contains("Shutdown"));
    let _ = std::fs::remove_dir_all(&base);
}
