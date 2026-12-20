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

fn write_offline_reseed_config(tmp: &support::Fixture, name: &str) -> std::path::PathBuf {
    let path = tmp.path().join(name);
    std::fs::write(&path, "reseed.urls=\nreseed.yggurls=\nhttp.enabled=false\nhttpproxy.enabled=false\nsocksproxy.enabled=false\nsam.enabled=false\nssu2.enabled=false\nupnp.enabled=false\naddressbook.defaulturl=\naddressbook.subscriptions=\n").unwrap();
    path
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
    let package_unit =
        std::fs::read_to_string(root.join("contrib/ghosts-package.service")).unwrap();
    for required in [
        "[Unit]",
        "Description=Ghosts I2P router daemon",
        "[Service]",
        "ExecStartPre=/usr/bin/ghosts --prepare-live %h/.local/share/ghosts/router --config %h/.config/ghosts/ghosts.conf",
        "ExecStart=/usr/bin/ghosts --daemon-live %h/.local/share/ghosts/router --config %h/.config/ghosts/ghosts.conf",
        "ExecStop=/usr/bin/ghosts --stop",
        "Restart=on-failure",
        "RestartSec=2",
        "[Install]",
        "WantedBy=default.target",
    ] {
        assert!(
            package_unit.contains(required),
            "missing package unit line: {required}"
        );
    }
    let desktop = std::fs::read_to_string(root.join("contrib/ghosts-ui.desktop")).unwrap();
    for required in [
        "Type=Application",
        "Name=Ghosts UI",
        "Exec=ghosts-ui --minimized",
        "Icon=ghosts",
        "Terminal=false",
        "Categories=Network;",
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
    let config = write_offline_reseed_config(&tmp, "offline-reseed.conf");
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
            "--config",
            config.to_str().unwrap(),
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
            "--config",
            config.to_str().unwrap(),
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

#[test]
fn install_user_writes_xdg_assets_and_initializes_store_idempotently() {
    use ghosts::install::{Error, InstallOptions, install_user};
    let tmp = support::Fixture::new();
    let config_home = tmp.path().join("config");
    let data_home = tmp.path().join("data");
    std::fs::create_dir_all(&config_home).unwrap();
    std::fs::create_dir_all(&data_home).unwrap();
    let geoip = tmp.path().join("geoip");
    std::fs::create_dir_all(&geoip).unwrap();
    let options = InstallOptions {
        daemon_binary: std::path::PathBuf::from("/opt/ghosts/bin/ghosts"),
        ui_binary: std::path::PathBuf::from("/opt/ghosts/bin/ghosts-ui"),
        config_home: config_home.clone(),
        data_home: data_home.clone(),
        listen: "127.0.0.1:14567".parse().unwrap(),
        advertise: Some("8.8.8.8:14567".parse().unwrap()),
        geoip: Some(geoip.clone()),
        enable: false,
    };
    let report = install_user(&options).unwrap();
    assert!(report.initialized);
    assert!(!report.enabled);
    assert!(report.warnings.is_empty());
    assert_eq!(report.config_path, config_home.join("ghosts/ghosts.conf"));
    assert_eq!(report.store_path, data_home.join("ghosts/router"));
    assert!(report.store_path.join("router-state").is_file());
    assert!(
        data_home
            .join("ghosts/certificates/reseed/acetone_at_mail.i2p.crt")
            .is_file()
    );
    let template = std::fs::read_to_string(&report.config_path).unwrap();
    assert!(template.contains("# upnp.enabled=false"));
    assert!(template.contains("i2pd reseed mirrors"));
    assert!(template.contains("address4=127.0.0.1\n"));
    assert!(template.contains("port=14567\n"));
    assert!(template.contains("host=8.8.8.8\n"));
    let parsed = ghosts_core::config::RouterConfig::load(
        &template,
        &[],
        ghosts_core::config::ParseLimits::default(),
    )
    .unwrap();
    assert_eq!(parsed.address4, Some(std::net::Ipv4Addr::new(127, 0, 0, 1)));
    assert_eq!(parsed.port, 14567);
    assert_eq!(
        parsed.host,
        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)))
    );
    let unit = std::fs::read_to_string(&report.unit_path).unwrap();
    assert!(unit.contains("ExecStart=/opt/ghosts/bin/ghosts --daemon-live"));
    assert!(unit.contains(&format!("--config {}", report.config_path.display())));
    assert!(!unit.contains("--listen"));
    assert!(!unit.contains("--advertise"));
    assert!(unit.contains(&format!("--geoip {}", geoip.display())));
    assert!(unit.contains("ExecStop=/opt/ghosts/bin/ghosts --stop"));
    assert!(unit.contains("Restart=on-failure"));
    let desktop = std::fs::read_to_string(&report.autostart_path).unwrap();
    assert!(desktop.contains("Exec=/opt/ghosts/bin/ghosts-ui --minimized"));
    assert_eq!(
        desktop,
        std::fs::read_to_string(&report.desktop_path).unwrap()
    );
    assert_eq!(
        report.icon_path,
        data_home.join("icons/hicolor/scalable/apps/ghosts.svg")
    );
    assert_eq!(
        report.icon_png_path,
        data_home.join("icons/hicolor/128x128/apps/ghosts.png")
    );
    let svg = std::fs::read_to_string(&report.icon_path).unwrap();
    assert!(svg.starts_with("<svg") && svg.contains("</svg>"));
    let png = std::fs::read(&report.icon_png_path).unwrap();
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));

    // A second install keeps the existing config and identity store.
    let marker = "loglevel=warn\nbandwidth=128\nshare=50\n";
    std::fs::write(&report.config_path, marker).unwrap();
    let second = install_user(&options).unwrap();
    assert!(!second.initialized);
    assert_eq!(
        std::fs::read_to_string(&second.config_path).unwrap(),
        marker
    );

    let mut missing_advertise = options.clone();
    missing_advertise.advertise = None;
    missing_advertise.enable = false;
    let warning = install_user(&missing_advertise).unwrap();
    assert!(
        warning
            .warnings
            .iter()
            .any(|line| line.contains("--advertise"))
    );
    let mut bad_geoip = options.clone();
    bad_geoip.geoip = Some(tmp.path().join("missing"));
    assert!(matches!(install_user(&bad_geoip), Err(Error::InvalidPath)));
}

#[test]
fn prepare_live_store_initializes_config_and_identity_idempotently() {
    use ghosts::install::{Error, prepare_live_store};
    let tmp = support::Fixture::new();
    let config = tmp.path().join("config/ghosts/ghosts.conf");
    let store = tmp.path().join("data/ghosts/router");
    let first = prepare_live_store(&config, &store).unwrap();
    assert!(first.config_created);
    assert!(first.store_initialized);
    assert!(config.is_file());
    assert!(store.join("router-state").is_file());
    assert!(first.config_path == config);
    assert!(first.store_path == store);

    let marker = "loglevel=warn\nbandwidth=128\nshare=50\n";
    std::fs::write(&config, marker).unwrap();
    let second = prepare_live_store(&config, &store).unwrap();
    assert!(!second.config_created);
    assert!(!second.store_initialized);
    assert_eq!(std::fs::read_to_string(&config).unwrap(), marker);

    assert!(matches!(
        prepare_live_store(Path::new("relative.conf"), &store),
        Err(Error::InvalidPath)
    ));
    std::fs::write(&config, "not a valid config\n").unwrap();
    assert!(matches!(
        prepare_live_store(&config, &store),
        Err(Error::Config)
    ));
}

#[test]
fn prepared_store_starts_and_stops_packaged_live_daemon() {
    let tmp = support::Fixture::new();
    let runtime = tmp.path().join("runtime");
    std::fs::create_dir_all(&runtime).unwrap();
    let config = tmp.path().join("config/ghosts/ghosts.conf");
    let store = tmp.path().join("data/ghosts/router");
    let socket = runtime.join("ghosts/control.sock");
    let prepared = Command::new(env!("CARGO_BIN_EXE_ghosts"))
        .args([
            "--prepare-live",
            store.to_str().unwrap(),
            "--config",
            config.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(prepared.status.success(), "{prepared:?}");
    assert!(String::from_utf8_lossy(&prepared.stdout).contains("prepared"));
    std::fs::write(&config, "reseed.urls=\nreseed.yggurls=\nhttp.enabled=false\nhttpproxy.enabled=false\nsocksproxy.enabled=false\nsam.enabled=false\nssu2.enabled=false\nupnp.enabled=false\naddressbook.defaulturl=\naddressbook.subscriptions=\n").unwrap();
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_ghosts"))
        .args([
            "--daemon-live",
            store.to_str().unwrap(),
            "--config",
            config.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--dial-peers",
            "0",
        ])
        .env("XDG_RUNTIME_DIR", &runtime)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&socket, &mut daemon);
    let stop = Command::new(env!("CARGO_BIN_EXE_ghosts"))
        .arg("--stop")
        .env("XDG_RUNTIME_DIR", &runtime)
        .output()
        .unwrap();
    assert!(stop.status.success(), "{stop:?}");
    let status = wait_exit(&mut daemon, Duration::from_secs(5));
    assert!(status.success());
    assert!(!socket.exists());
    // Re-preparing the existing store must keep the same identity.
    let again = prepare_again(&store, &config);
    assert!(again.contains("existing"));
}

fn prepare_again(store: &Path, config: &Path) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_ghosts"))
        .args([
            "--prepare-live",
            store.to_str().unwrap(),
            "--config",
            config.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}
