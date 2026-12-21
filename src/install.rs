//! User-level CachyOS/Linux installer: writes XDG config, initializes the
//! locked router store if needed, installs a user systemd unit, desktop entry,
//! autostart entry and icon, then optionally enables the user service.
use crate::router::Router;
use ghosts_i2p_core::{
    config::{ParseLimits, RouterConfig},
    storage::DataDir,
    time::{Clock, SystemClock},
};
use std::{
    fs, io,
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

const CONFIG_TEMPLATE: &str = "# Ghosts-I2P main configuration (i2pd-compatible keys; see docs/M04.md)\n# Built-in defaults use Ghosts-I2P non-conflicting local ports so this router can\n# coexist with i2pd: HTTP proxy 14444, SOCKS 14447, web console 17070, SAM 17656,\n# I2CP 17654, NTCP2/SSU2 51777. Default log level is info, printed to stdout.\n# Web console, SAM and UPnP are disabled by default; HTTP/SOCKS proxies, NTCP2/SSU2\n# and i2pd reseed mirrors with bundled SU3 signer certificates are enabled.\n# Uncomment and edit supported options below as needed:\n# loglevel=info\n# bandwidth=O\n# limits.transittunnels=3500\n# port=51777\n# host=\n# floodfill=true\n# nat=true\n# upnp.enabled=false\n# http.enabled=false\n# http.port=17070\n# httpproxy.enabled=true\n# httpproxy.port=14444\n# socksproxy.enabled=true\n# socksproxy.port=14447\n# sam.enabled=false\n# sam.port=17656\n# ssu2.enabled=true\n# reseed.urls=\n";
fn install_config_text(listen: SocketAddr, advertise: Option<SocketAddr>) -> String {
    let mut text = CONFIG_TEMPLATE.to_owned();
    match listen.ip() {
        std::net::IpAddr::V4(address) if !address.is_unspecified() => {
            text.push_str(&format!("address4={address}\n"));
        }
        std::net::IpAddr::V6(address) => {
            text.push_str("ipv4=false\nipv6=true\n");
            if !address.is_unspecified() {
                text.push_str(&format!("address6={address}\n"));
            }
        }
        _ => {}
    }
    if listen.port() != 0 {
        text.push_str(&format!("port={}\n", listen.port()));
    }
    if let Some(advertise) = advertise {
        text.push_str(&format!("host={}\n", advertise.ip()));
    }
    text
}

const ICON_SVG: &[u8] = include_bytes!("../ui/tray-icon.svg");
const ICON_PNG: &[u8] = include_bytes!("../ui/tray-icon.png");
const ICON_SCALABLE_SIZE: &str = "scalable";
const ICON_PNG_SIZE: &str = "128x128";

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub daemon_binary: PathBuf,
    pub ui_binary: PathBuf,
    pub config_home: PathBuf,
    pub data_home: PathBuf,
    pub listen: SocketAddr,
    pub advertise: Option<SocketAddr>,
    pub geoip: Option<PathBuf>,
    pub enable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReport {
    pub config_path: PathBuf,
    pub store_path: PathBuf,
    pub unit_path: PathBuf,
    pub desktop_path: PathBuf,
    pub autostart_path: PathBuf,
    pub icon_path: PathBuf,
    pub icon_png_path: PathBuf,
    pub initialized: bool,
    pub enabled: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub enum Error {
    Io(io::ErrorKind),
    Config,
    Storage(String),
    InvalidPath,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "install: {self:?}")
    }
}
impl std::error::Error for Error {}

fn ensure_private_dir(path: &Path) -> Result<(), Error> {
    if !path.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|error| Error::Io(error.kind()))?;
    }
    let metadata = fs::symlink_metadata(path).map_err(|error| Error::Io(error.kind()))?;
    if !metadata.is_dir() {
        return Err(Error::InvalidPath);
    }
    Ok(())
}

fn ensure_dir(path: &Path) -> Result<(), Error> {
    if !path.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(path)
            .map_err(|error| Error::Io(error.kind()))?;
    }
    Ok(())
}

fn quote_exec(path: &Path) -> Result<String, Error> {
    let text = path.to_str().ok_or(Error::InvalidPath)?;
    if text.contains(['\n', '\r', '\0']) || text.is_empty() {
        return Err(Error::InvalidPath);
    }
    if text
        .bytes()
        .any(|byte| byte == b' ' || byte == b'\t' || byte == b'"')
    {
        Ok(format!(
            "\"{}\"",
            text.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    } else {
        Ok(text.to_owned())
    }
}

fn absolute(path: &Path) -> Result<PathBuf, Error> {
    if path.is_absolute() {
        Ok(path.to_owned())
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .map_err(|error| Error::Io(error.kind()))
    }
}

/// Idempotently create the user config template and initialize a missing live
/// router store. Used by the packaged systemd service `ExecStartPre` so enabling
/// the installed user unit works without a separate manual identity bootstrap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareReport {
    pub config_path: PathBuf,
    pub store_path: PathBuf,
    pub config_created: bool,
    pub store_initialized: bool,
}

pub fn prepare_live_store(config_path: &Path, store_path: &Path) -> Result<PrepareReport, Error> {
    let clean = |path: &Path| {
        path.is_absolute()
            && path.file_name().is_some()
            && !path
                .components()
                .any(|component| component == std::path::Component::ParentDir)
    };
    if !clean(config_path) || !clean(store_path) {
        return Err(Error::InvalidPath);
    }
    let config_dir = config_path.parent().ok_or(Error::InvalidPath)?;
    ensure_private_dir(config_dir)?;
    let config_created = !config_path.exists();
    if config_created {
        fs::write(config_path, CONFIG_TEMPLATE).map_err(|error| Error::Io(error.kind()))?;
        let _ = fs::set_permissions(config_path, fs::Permissions::from_mode(0o600));
    }
    let text = fs::read_to_string(config_path).map_err(|error| Error::Io(error.kind()))?;
    let config =
        RouterConfig::load(&text, &[], ParseLimits::default()).map_err(|_| Error::Config)?;
    let store_parent = store_path.parent().ok_or(Error::InvalidPath)?;
    ensure_private_dir(store_parent)?;
    let name = store_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(Error::InvalidPath)?;
    let store_initialized = !store_path.exists();
    if store_initialized {
        let dir = DataDir::create(store_parent, name)
            .map_err(|error| Error::Storage(format!("{error:?}")))?;
        let now = SystemClock::default().wall().map_err(|_| Error::Config)?;
        let router = Router::initialize(dir, &config, now)
            .map_err(|error| Error::Storage(format!("{error}")))?;
        drop(router);
    } else if !store_path.is_dir() {
        return Err(Error::InvalidPath);
    }
    Ok(PrepareReport {
        config_path: config_path.to_owned(),
        store_path: store_path.to_owned(),
        config_created,
        store_initialized,
    })
}

pub fn install_user(options: &InstallOptions) -> Result<InstallReport, Error> {
    let daemon = absolute(&options.daemon_binary)?;
    let ui = absolute(&options.ui_binary)?;
    for path in [&daemon, &ui] {
        let Some(text) = path.to_str() else {
            return Err(Error::InvalidPath);
        };
        if text.is_empty() || text.contains(['\n', '\r', '\0']) {
            return Err(Error::InvalidPath);
        }
    }
    let config_dir = options.config_home.join("ghosts-i2p");
    let data_dir = options.data_home.join("ghosts-i2p");
    ensure_private_dir(&config_dir)?;
    ensure_private_dir(&data_dir)?;
    let cert_dir = data_dir.join("certificates/reseed");
    ensure_dir(&cert_dir)?;
    for (name, pem) in ghosts_i2p_netdb::reseed::BUNDLED_RESEED_CERTIFICATES {
        fs::write(cert_dir.join(name), pem).map_err(|error| Error::Io(error.kind()))?;
    }
    let config_path = config_dir.join("ghosts-i2p.conf");
    let store_path = data_dir.join("router");
    let advertise_needs_cli = options.advertise.is_some_and(|advertise| {
        advertise.port() != 0 && advertise.port() != options.listen.port()
    });
    if !config_path.exists() {
        fs::write(
            &config_path,
            install_config_text(options.listen, options.advertise),
        )
        .map_err(|error| Error::Io(error.kind()))?;
        let _ = fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600));
    }
    let text = fs::read_to_string(&config_path).map_err(|error| Error::Io(error.kind()))?;
    let config =
        RouterConfig::load(&text, &[], ParseLimits::default()).map_err(|_| Error::Config)?;
    let mut initialized = false;
    if !store_path.exists() {
        let parent = store_path.parent().ok_or(Error::InvalidPath)?;
        let name = store_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(Error::InvalidPath)?;
        let dir =
            DataDir::create(parent, name).map_err(|error| Error::Storage(format!("{error:?}")))?;
        let now = SystemClock::default().wall().map_err(|_| Error::Config)?;
        let router = Router::initialize(dir, &config, now)
            .map_err(|error| Error::Storage(format!("{error}")))?;
        drop(router);
        initialized = true;
    }
    let geoip = match &options.geoip {
        Some(path) => {
            let path = absolute(path)?;
            if !path.is_dir() {
                return Err(Error::InvalidPath);
            }
            Some(path)
        }
        None => None,
    };

    let export_dir = options.config_home.join("systemd/user");
    let autostart_dir = options.config_home.join("autostart");
    let applications_dir = options.data_home.join("applications");
    let icon_path = options
        .data_home
        .join("icons/hicolor")
        .join(ICON_SCALABLE_SIZE)
        .join("apps/ghosts-i2p.svg");
    let icon_png_path = options
        .data_home
        .join("icons/hicolor")
        .join(ICON_PNG_SIZE)
        .join("apps/ghosts-i2p.png");
    for dir in [&export_dir, &autostart_dir, &applications_dir] {
        ensure_dir(dir)?;
    }
    for icon_file in [&icon_path, &icon_png_path] {
        if let Some(parent) = icon_file.parent() {
            ensure_dir(parent)?;
        }
    }
    fs::write(&icon_path, ICON_SVG).map_err(|error| Error::Io(error.kind()))?;
    fs::write(&icon_png_path, ICON_PNG).map_err(|error| Error::Io(error.kind()))?;

    let mut exec = format!(
        "{} --daemon-live {} --config {}",
        quote_exec(&daemon)?,
        quote_exec(&store_path)?,
        quote_exec(&config_path)?
    );
    if advertise_needs_cli && let Some(advertise) = options.advertise {
        exec.push_str(&format!(" --advertise {advertise}"));
    }
    if let Some(geoip) = &geoip {
        exec.push_str(&format!(" --geoip {}", quote_exec(geoip)?));
    }
    let unit_path = export_dir.join("ghosts-i2p.service");
    let unit = format!(
        "[Unit]\nDescription=Ghosts-I2P router daemon\nAfter=network.target\n\n[Service]\nType=simple\nExecStart={exec}\nExecStop={} --stop\nRestart=on-failure\nRestartSec=2\n\n[Install]\nWantedBy=default.target\n",
        quote_exec(&daemon)?
    );
    fs::write(&unit_path, unit).map_err(|error| Error::Io(error.kind()))?;

    let desktop = format!(
        "[Desktop Entry]\nType=Application\nName=Ghosts-I2P UI\nComment=Slint desktop client for the Ghosts-I2P daemon\nExec={} --minimized\nIcon=ghosts-i2p\nTerminal=false\nCategories=Network;\nStartupNotify=true\nStartupWMClass=ghosts-i2p-ui\nX-GNOME-Autostart-enabled=true\n",
        quote_exec(&ui)?
    );
    let desktop_path = applications_dir.join("ghosts-i2p-ui.desktop");
    let autostart_path = autostart_dir.join("ghosts-i2p-ui.desktop");
    fs::write(&desktop_path, &desktop).map_err(|error| Error::Io(error.kind()))?;
    fs::write(&autostart_path, &desktop).map_err(|error| Error::Io(error.kind()))?;

    let mut warnings = Vec::new();
    if options.advertise.is_none() {
        warnings.push(
            "No --advertise address given: the router starts unpublished unless UPnP is enabled (disabled by default) and discovers a public external address."
                .to_owned(),
        );
    }
    let mut enabled = false;
    if options.enable {
        let reload = Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .status()
            .is_ok_and(|status| status.success());
        let started = reload
            && Command::new("systemctl")
                .args(["--user", "enable", "--now", "ghosts-i2p.service"])
                .status()
                .is_ok_and(|status| status.success());
        if started {
            enabled = true;
        } else {
            warnings.push(
                "Could not enable ghosts-i2p.service automatically; run: systemctl --user daemon-reload && systemctl --user enable --now ghosts-i2p.service"
                    .to_owned(),
            );
        }
    }
    Ok(InstallReport {
        config_path,
        store_path,
        unit_path,
        desktop_path,
        autostart_path,
        icon_path,
        icon_png_path,
        initialized,
        enabled,
        warnings,
    })
}
