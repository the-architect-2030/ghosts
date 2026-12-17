#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "../crates/ghosts-core/tests/support/storage_fixture.rs"]
mod support;

use std::{
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

fn wait_for(path: &Path, child: &mut Child) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if path.exists() {
            return;
        }
        if let Some(status) = child.try_wait().unwrap() {
            panic!("daemon exited before socket appeared: {status}");
        }
        assert!(Instant::now() < deadline, "timed out waiting for socket");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_exit(child: &mut Child, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("timed out waiting for daemon exit");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn packaged_systemd_and_autostart_entries_keep_required_lifecycle_contract() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let unit = std::fs::read_to_string(root.join("contrib/ghosts.service")).unwrap();
    for required in [
        "[Unit]",
        "Description=Ghosts I2P router daemon",
        "[Service]",
        "ExecStart=%h/.local/bin/ghosts --daemon-live",
        "ExecStop=%h/.local/bin/ghosts --stop",
        "Restart=on-failure",
        "RestartSec=2",
        "[Install]",
        "WantedBy=default.target",
    ] {
        assert!(unit.contains(required), "missing unit line: {required}");
    }
    let desktop = std::fs::read_to_string(root.join("contrib/ghosts-ui.desktop")).unwrap();
    for required in [
        "Type=Application",
        "Exec=ghosts-ui --minimized",
        "Terminal=false",
        "X-GNOME-Autostart-enabled=true",
    ] {
        assert!(
            desktop.contains(required),
            "missing desktop line: {required}"
        );
    }
}

#[test]
fn cli_live_daemon_restart_and_stop_lifecycle_round_trips() {
    let tmp = support::Fixture::new();
    let runtime = tmp.path().join("runtime");
    std::fs::create_dir_all(&runtime).unwrap();
    let store = tmp.path().join("live");
    let socket = runtime.join("ghosts/control.sock");
    let store_s = store.to_str().unwrap();
    let mut first = Command::new(env!("CARGO_BIN_EXE_ghosts"))
        .args([
            "--daemon-init-live",
            store_s,
            "--listen",
            "127.0.0.1:0",
            "--advertise",
            "8.8.8.8:4567",
            "--dial-peers",
            "0",
        ])
        .env("XDG_RUNTIME_DIR", &runtime)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&socket, &mut first);
    let restart = Command::new(env!("CARGO_BIN_EXE_ghosts"))
        .arg("--restart")
        .env("XDG_RUNTIME_DIR", &runtime)
        .output()
        .unwrap();
    assert!(restart.status.success(), "{restart:?}");
    assert!(String::from_utf8_lossy(&restart.stdout).contains("Restart requested"));
    let status = wait_exit(&mut first, Duration::from_secs(5));
    assert_eq!(status.code(), Some(75));
    assert!(!socket.exists());

    let mut second = Command::new(env!("CARGO_BIN_EXE_ghosts"))
        .args([
            "--daemon-live",
            store_s,
            "--listen",
            "127.0.0.1:0",
            "--advertise",
            "8.8.8.8:4567",
            "--dial-peers",
            "0",
        ])
        .env("XDG_RUNTIME_DIR", &runtime)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&socket, &mut second);
    let stop = Command::new(env!("CARGO_BIN_EXE_ghosts"))
        .arg("--stop")
        .env("XDG_RUNTIME_DIR", &runtime)
        .output()
        .unwrap();
    assert!(stop.status.success(), "{stop:?}");
    assert!(String::from_utf8_lossy(&stop.stdout).contains("Shutdown requested"));
    let status = wait_exit(&mut second, Duration::from_secs(5));
    assert!(status.success());
    assert!(!socket.exists());
}
