#![cfg(target_os = "linux")]
#[path = "../crates/ghosts-i2p-core/tests/support/storage_fixture.rs"]
mod support;

use std::{
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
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
            panic!("daemon exited before dev socket appeared: {status}");
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for dev socket"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_exit(child: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "dev daemon did not stop");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn development_defaults_stay_in_private_temporary_root_not_xdg() {
    let tmp = support::Fixture::new();
    let tmp_root = tmp.path().join("tmp-root");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&tmp_root)
        .unwrap();
    let uid = std::fs::metadata("/proc/self").unwrap().uid();
    let dev = tmp_root.join(format!("ghosts-i2p-dev-{uid}"));
    let xdg_config = tmp.path().join("xdg-config");
    let xdg_data = tmp.path().join("xdg-data");
    let xdg_state = tmp.path().join("xdg-state");
    let xdg_runtime = tmp.path().join("xdg-runtime");
    let configure = |command: &mut Command| {
        command
            .env("TMPDIR", &tmp_root)
            .env_remove("GHOSTS_I2P_DEV_ROOT")
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_DATA_HOME", &xdg_data)
            .env("XDG_STATE_HOME", &xdg_state)
            .env("XDG_RUNTIME_DIR", &xdg_runtime);
    };

    let prepared = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"));
    let mut prepared = prepared;
    configure(&mut prepared);
    let prepared = prepared.arg("--prepare-live").output().unwrap();
    assert!(prepared.status.success(), "{prepared:?}");
    let stdout = String::from_utf8_lossy(&prepared.stdout);
    let config = dev.join("config/ghosts-i2p/ghosts-i2p.conf");
    let store = dev.join("data/ghosts-i2p/router");
    let socket = dev.join("run/ghosts-i2p/control.sock");
    assert!(stdout.contains(&config.display().to_string()), "{stdout}");
    assert!(stdout.contains(&store.display().to_string()), "{stdout}");
    assert!(config.is_file());
    assert!(store.join("router-state").is_file());
    assert_eq!(
        std::fs::metadata(&dev).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(!xdg_config.exists());
    assert!(!xdg_data.exists());
    assert!(!xdg_state.exists());
    assert!(!xdg_runtime.exists());

    std::fs::write(
        &config,
        "reseed.urls=\nreseed.yggurls=\nhttp.enabled=false\nhttpproxy.enabled=false\nsocksproxy.enabled=false\nsam.enabled=false\nssu2.enabled=false\nupnp.enabled=false\naddressbook.defaulturl=\naddressbook.subscriptions=\n",
    )
    .unwrap();
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"));
    configure(&mut daemon);
    let mut daemon = daemon
        .args([
            "--daemon-live",
            "--listen",
            "127.0.0.1:0",
            "--advertise",
            "8.8.8.8:4567",
            "--dial-peers",
            "0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&socket, &mut daemon);
    assert!(!xdg_runtime.exists());

    let mut stop = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"));
    configure(&mut stop);
    let stop = stop.arg("--stop").output().unwrap();
    assert!(stop.status.success(), "{stop:?}");
    assert!(String::from_utf8_lossy(&stop.stdout).contains("Shutdown requested"));
    assert!(wait_exit(&mut daemon).success());
    assert!(!socket.exists());
    for path in [&xdg_config, &xdg_data, &xdg_state, &xdg_runtime] {
        assert!(!path.exists(), "XDG path was touched: {}", path.display());
    }
}

#[test]
fn no_argument_development_run_starts_live_router_with_terminal_logs() {
    let tmp = support::Fixture::new();
    let dev = tmp.path().join("dev-root");
    let config_dir = dev.join("config/ghosts-i2p");
    let mut builder = std::fs::DirBuilder::new();
    builder
        .mode(0o700)
        .recursive(true)
        .create(&config_dir)
        .unwrap();
    let xdg_config = tmp.path().join("xdg-config");
    let xdg_data = tmp.path().join("xdg-data");
    let xdg_state = tmp.path().join("xdg-state");
    let xdg_runtime = tmp.path().join("xdg-runtime");
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let config = config_dir.join("ghosts-i2p.conf");
    std::fs::write(
        &config,
        format!(
            "loglevel=info\nport={port}\nntcp2.enabled=true\nntcp2.published=true\nntcp2.port={port}\nssu2.enabled=false\nhttp.enabled=false\nhttpproxy.enabled=false\nsocksproxy.enabled=false\nsam.enabled=false\ni2cp.enabled=false\nbob.enabled=false\nupnp.enabled=false\nnat=false\nreseed.urls=\nreseed.yggurls=\naddressbook.defaulturl=\naddressbook.subscriptions=\n"
        ),
    )
    .unwrap();
    let socket = dev.join("run/ghosts-i2p/control.sock");
    let configure = |command: &mut Command| {
        command
            .env("GHOSTS_I2P_DEV_ROOT", &dev)
            .env("XDG_CONFIG_HOME", &xdg_config)
            .env("XDG_DATA_HOME", &xdg_data)
            .env("XDG_STATE_HOME", &xdg_state)
            .env("XDG_RUNTIME_DIR", &xdg_runtime);
    };
    let mut command = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"));
    configure(&mut command);
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    wait_for(&socket, &mut child);
    let mut stop = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"));
    configure(&mut stop);
    let stop = stop.arg("--stop").output().unwrap();
    assert!(stop.status.success(), "{stop:?}");
    assert!(String::from_utf8_lossy(&stop.stdout).contains("Shutdown requested"));
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("live runtime started"), "{stdout}");
    assert!(stdout.contains("Ghosts-I2P"), "{stdout}");
    assert!(stdout.contains("listening on"), "{stdout}");
    assert!(stdout.contains("ntcp2"), "{stdout}");
    assert!(stdout.contains("router store"), "{stdout}");
    for path in [&xdg_config, &xdg_data, &xdg_state, &xdg_runtime] {
        assert!(!path.exists(), "XDG path was touched: {}", path.display());
    }
}

#[test]
fn existing_xdg_ghosts_directories_opt_development_binary_into_persistent_paths() {
    let tmp = support::Fixture::new();
    let tmp_root = tmp.path().join("tmp-root");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&tmp_root)
        .unwrap();
    let xdg_config = tmp.path().join("xdg-config");
    let xdg_data = tmp.path().join("xdg-data");
    let xdg_state = tmp.path().join("xdg-state");
    let xdg_runtime = tmp.path().join("xdg-runtime");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(xdg_config.join("ghosts-i2p"))
        .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ghosts-i2p"))
        .arg("--prepare-live")
        .env("TMPDIR", &tmp_root)
        .env_remove("GHOSTS_I2P_DEV_ROOT")
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("XDG_RUNTIME_DIR", &xdg_runtime)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let config = xdg_config.join("ghosts-i2p/ghosts-i2p.conf");
    let store = xdg_data.join("ghosts-i2p/router");
    assert!(stdout.contains(&config.display().to_string()), "{stdout}");
    assert!(stdout.contains(&store.display().to_string()), "{stdout}");
    assert!(config.is_file());
    assert!(store.join("router-state").is_file());
    assert_eq!(std::fs::read_dir(&tmp_root).unwrap().count(), 0);
}
