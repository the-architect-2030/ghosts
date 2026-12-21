//! Explicit offline commands only. No automatic startup or path discovery.

use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

const STATUS: &str = "ghosts-i2p is an experimental pure-Rust I2P router.\nLive NTCP2 TCP and optional SSU2 UDP operation are available with --daemon-live,\nalong with NetDb, tunnel pools, destinations, streaming and local client listeners.\nNo anonymity protection is active. Use --help for commands.\n";
const RESTART_EXIT_CODE: u8 = 75;
const DEFAULT_DIAL_PEERS: usize = 32;
const HELP: &str = "ghosts-i2p — pure-Rust I2P router rewrite\n\nUsage: ghosts-i2p [--help | --version | --status | --stop | --restart]\n       ghosts-i2p --install-user [--listen ADDR] [--advertise ADDR] [--geoip DIR] [--no-enable]
       ghosts-i2p --prepare-live [DIR] [--config FILE]\n       ghosts-i2p --check-config < FILE (validate main INI on stdin)\n       ghosts-i2p --init-offline DIR\n       ghosts-i2p --snapshot-offline DIR (redacted viewer JSON)\n       ghosts-i2p --check-offline DIR\n       ghosts-i2p --refresh-offline DIR\n       ghosts-i2p --daemon-offline DIR\n       ghosts-i2p --daemon-init-offline DIR\n       ghosts-i2p --daemon-live [DIR] [--listen ADDR] [--advertise ADDR] [--config FILE]\n                               [--reseed FILE | --reseed-url URL] [--certs DIR] [--dial-peers N]\n                               [--nat-pmp GATEWAY_IPV4]\n                               [--socks ADDR] [--http ADDR] [--sam ADDR] [--sam-udp ADDR]\n                               [--i2cp ADDR] [--ssu2-listen ADDR] [--ssu2-advertise ADDR]\n                               [--clients-config FILE] [--hosts FILE] [--geoip DIR]\n                               [--udp-forwarder LISTEN,DESTINATION,PORT]...\n                               [--i2pcontrol-tls ADDR --i2pcontrol-cert FILE --i2pcontrol-key FILE]\n       ghosts-i2p --daemon-init-live [DIR] [--listen ADDR] [--advertise ADDR] [--config FILE]\n                               [--reseed FILE | --reseed-url URL] [--certs DIR] [--dial-peers N]\n                               [--nat-pmp GATEWAY_IPV4]\n                               [--socks ADDR] [--http ADDR] [--sam ADDR] [--sam-udp ADDR]\n                               [--i2cp ADDR] [--ssu2-listen ADDR] [--ssu2-advertise ADDR]\n                               [--clients-config FILE] [--hosts FILE] [--geoip DIR]\n                               [--udp-forwarder LISTEN,DESTINATION,PORT]...\n                               [--i2pcontrol-tls ADDR --i2pcontrol-cert FILE --i2pcontrol-key FILE]\n\nWith no arguments, start the live I2P router using the default paths and network settings.\nUse --status for the short build status text. Offline commands require Linux,\nan absolute path and the default network (2). Live commands run the mio router\nloop with a Unix control socket and nonblocking NTCP2 TCP / optional SSU2 UDP\nlisteners; --listen defaults to 0.0.0.0:51777 (or config port), and --advertise\nor host= publishes a public NTCP2/SSU2 address (host=IP:PORT advertises that external port and, when port is unset, also uses it for local listeners; UPnP can discover one when enabled).\nBuilt-in i2pd-compatible reseed URLs and bundled SU3 signer certificates are\nused by default; --certs DIR overrides the trust directory for local SU3 files\nor HTTPS URLs. HTTPS chains use pure-Rust rustls with webpki roots. Stored peers\nare dialed (up to --dial-peers, default 32) and periodic exploratory NetDb lookups populate known routers. No anonymity protection is active.\nWhen DIR is omitted, development binaries under target/ use XDG user paths when\nan existing ghosts-i2p directory is present under ~/.config, ~/.local/share or\n~/.local/state (opt-in persistence); otherwise they use a private\n/tmp/ghosts-i2p-dev-<uid>/ tree for config, store, UI state and socket (cleared\non reboot). Installed package binaries always use XDG user paths. --install-user\nalways performs a normal user installation. GHOSTS_I2P_DEV_ROOT forces a custom\ndevelopment root. Default local ports avoid i2pd conflicts: HTTP proxy 14444,\nSOCKS 14447, web console 17070, SAM 17656, I2CP 17654, NTCP2/SSU2 51777.\nWeb console, SAM and UPnP are disabled by default and can be enabled in config.\nDefault log level is info and logs go to stdout unless logfile/log is configured.\n";

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Init,
    Check,
    Refresh,
    Snapshot,
    Daemon { init: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UdpForwardSpec {
    listen: std::net::SocketAddr,
    destination: String,
    port: u16,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct LiveServices {
    geoip: Option<std::path::PathBuf>,
    socks: Option<std::net::SocketAddr>,
    http: Option<std::net::SocketAddr>,
    sam: Option<std::net::SocketAddr>,
    sam_udp: Option<std::net::SocketAddr>,
    i2cp: Option<std::net::SocketAddr>,
    ssu2_listen: Option<std::net::SocketAddr>,
    ssu2_advertise: Option<std::net::SocketAddr>,
    reseed_url: Option<String>,
    clients_config: Option<std::path::PathBuf>,
    hosts: Option<std::path::PathBuf>,
    udp_forwarders: Vec<UdpForwardSpec>,
    i2pcontrol_tls: Option<std::net::SocketAddr>,
    i2pcontrol_cert: Option<std::path::PathBuf>,
    i2pcontrol_key: Option<std::path::PathBuf>,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Status,
    Stop,
    Restart,
    InstallUser {
        listen: std::net::SocketAddr,
        advertise: Option<std::net::SocketAddr>,
        geoip: Option<std::path::PathBuf>,
        enable: bool,
    },
    PrepareLive {
        path: Option<std::path::PathBuf>,
        config: Option<std::path::PathBuf>,
    },
    CheckConfig,
    Offline(Action, std::path::PathBuf),
    Live {
        init: bool,
        path: Option<std::path::PathBuf>,
        listen: Option<std::net::SocketAddr>,
        advertise: Option<std::net::SocketAddr>,
        config: Option<std::path::PathBuf>,
        reseed: Option<std::path::PathBuf>,
        certs: Option<std::path::PathBuf>,
        dial_peers: usize,
        nat_pmp: Option<std::net::Ipv4Addr>,
        services: Box<LiveServices>,
    },
}

fn default_router_port(configured_port: u16, host_port: Option<u16>) -> u16 {
    if configured_port != 0 {
        configured_port
    } else {
        host_port.unwrap_or(ghosts_i2p_core::config::DEFAULT_ROUTER_PORT)
    }
}

fn default_live_command() -> Command {
    Command::Live {
        init: false,
        path: None,
        listen: None,
        advertise: None,
        config: None,
        reseed: None,
        certs: None,
        dial_peers: DEFAULT_DIAL_PEERS,
        nat_pmp: None,
        services: Box::new(LiveServices::default()),
    }
}

fn parse_command(args: impl Iterator<Item = OsString>) -> Result<Command, &'static str> {
    let mut args = args.peekable();
    let command = match args.next().as_deref() {
        None => default_live_command(),
        Some(arg) if arg == "--help" || arg == "-h" => Command::Help,
        Some(arg) if arg == "--version" || arg == "-V" => Command::Version,
        Some(arg) if arg == "--status" => Command::Status,
        Some(arg) if arg == "--stop" => Command::Stop,
        Some(arg) if arg == "--restart" => Command::Restart,
        Some(arg) if arg == "--install-user" => {
            let mut listen = std::net::SocketAddr::from((
                [0, 0, 0, 0],
                ghosts_i2p_core::config::DEFAULT_ROUTER_PORT,
            ));
            let mut advertise = None;
            let mut geoip = None;
            let mut enable = true;
            let mut listen_set = false;
            while let Some(option) = args.next() {
                match option.to_str() {
                    Some("--listen") => {
                        if listen_set {
                            return Err("duplicate --listen");
                        }
                        listen_set = true;
                        let value = args.next().ok_or("expected an option value")?;
                        listen = value
                            .to_str()
                            .ok_or("invalid --listen address")?
                            .parse()
                            .map_err(|_| "invalid --listen address")?;
                    }
                    Some("--advertise") => {
                        if advertise.is_some() {
                            return Err("duplicate --advertise");
                        }
                        let value = args.next().ok_or("expected an option value")?;
                        advertise = Some(
                            value
                                .to_str()
                                .ok_or("invalid --advertise address")?
                                .parse()
                                .map_err(|_| "invalid --advertise address")?,
                        );
                    }
                    Some("--geoip") => {
                        if geoip.is_some() {
                            return Err("duplicate --geoip");
                        }
                        let value = args.next().ok_or("expected an option value")?;
                        let path = std::path::PathBuf::from(value);
                        if path.file_name().is_none() {
                            return Err("--geoip must be a directory path");
                        }
                        geoip = Some(path);
                    }
                    Some("--no-enable") => enable = false,
                    _ => return Err("unknown install-user option; use --help"),
                }
            }
            Command::InstallUser {
                listen,
                advertise,
                geoip,
                enable,
            }
        }
        Some(arg) if arg == "--prepare-live" => {
            let mut path = None;
            if args
                .peek()
                .and_then(|value| value.to_str())
                .is_some_and(|value| !value.starts_with("--"))
            {
                let value = args.next().ok_or("expected an absolute directory path")?;
                let parsed = std::path::PathBuf::from(value);
                if !parsed.is_absolute()
                    || parsed.file_name().is_none()
                    || parsed
                        .components()
                        .any(|c| c == std::path::Component::ParentDir)
                {
                    return Err("expected an absolute directory path without parent traversal");
                }
                path = Some(parsed);
            }
            let mut config = None;
            while let Some(option) = args.next() {
                match option.to_str() {
                    Some("--config") => {
                        if config.is_some() {
                            return Err("duplicate --config");
                        }
                        let value = args.next().ok_or("expected an option value")?;
                        let path = std::path::PathBuf::from(value);
                        if !path.is_absolute()
                            || path.file_name().is_none()
                            || path
                                .components()
                                .any(|c| c == std::path::Component::ParentDir)
                        {
                            return Err("--config must be an absolute file path");
                        }
                        config = Some(path);
                    }
                    _ => return Err("unknown prepare-live option; use --help"),
                }
            }
            Command::PrepareLive { path, config }
        }
        Some(arg) if arg == "--check-config" => Command::CheckConfig,
        Some(flag) if flag == "--daemon-live" || flag == "--daemon-init-live" => {
            let init = flag == "--daemon-init-live";
            let mut path = None;
            if args
                .peek()
                .and_then(|value| value.to_str())
                .is_some_and(|value| !value.starts_with("--"))
            {
                let value = args.next().ok_or("expected an absolute directory path")?;
                let parsed = std::path::PathBuf::from(value);
                if !parsed.is_absolute()
                    || parsed.file_name().is_none()
                    || parsed
                        .components()
                        .any(|c| c == std::path::Component::ParentDir)
                {
                    return Err("expected an absolute directory path without parent traversal");
                }
                path = Some(parsed);
            }
            let mut listen = None;
            let mut advertise = None;
            let mut config = None;
            let mut reseed = None;
            let mut certs = None;
            let mut dial_peers = DEFAULT_DIAL_PEERS;
            let mut nat_pmp = None;
            let mut socks = None;
            let mut http = None;
            let mut sam = None;
            let mut sam_udp = None;
            let mut i2cp = None;
            let mut ssu2_listen = None;
            let mut ssu2_advertise = None;
            let mut reseed_url = None;
            let mut clients_config = None;
            let mut hosts = None;
            let mut udp_forwarders = Vec::new();
            let mut i2pcontrol_tls = None;
            let mut i2pcontrol_cert = None;
            let mut i2pcontrol_key = None;
            let mut geoip = None;
            while let Some(option) = args.next() {
                let value = args.next().ok_or("expected an option value")?;
                match option.to_str() {
                    Some("--listen") => {
                        if listen.is_some() {
                            return Err("duplicate --listen");
                        }
                        listen = Some(
                            value
                                .to_str()
                                .ok_or("invalid --listen address")?
                                .parse()
                                .map_err(|_| "invalid --listen address")?,
                        );
                    }
                    Some("--advertise") => {
                        if advertise.is_some() {
                            return Err("duplicate --advertise");
                        }
                        advertise = Some(
                            value
                                .to_str()
                                .ok_or("invalid --advertise address")?
                                .parse()
                                .map_err(|_| "invalid --advertise address")?,
                        );
                    }
                    Some("--config") => {
                        if config.is_some() {
                            return Err("duplicate --config");
                        }
                        let path = std::path::PathBuf::from(value);
                        if path.file_name().is_none() {
                            return Err("--config must be a file path");
                        }
                        config = Some(path);
                    }
                    Some("--reseed") => {
                        if reseed.is_some() {
                            return Err("duplicate --reseed");
                        }
                        let path = std::path::PathBuf::from(value);
                        if path.file_name().is_none() {
                            return Err("--reseed must be a file path");
                        }
                        reseed = Some(path);
                    }
                    Some("--reseed-url") => {
                        if reseed_url.is_some() {
                            return Err("duplicate --reseed-url");
                        }
                        let url = value.to_str().ok_or("invalid --reseed-url")?;
                        if !url.starts_with("https://") || url.len() > 2048 {
                            return Err("--reseed-url must be an https URL");
                        }
                        reseed_url = Some(url.to_owned());
                    }
                    Some("--certs") => {
                        if certs.is_some() {
                            return Err("duplicate --certs");
                        }
                        let path = std::path::PathBuf::from(value);
                        if path.file_name().is_none() {
                            return Err("--certs must be a directory path");
                        }
                        certs = Some(path);
                    }
                    Some("--dial-peers") => {
                        let count = value
                            .to_str()
                            .ok_or("invalid --dial-peers count")?
                            .parse::<usize>()
                            .map_err(|_| "invalid --dial-peers count")?;
                        if count > 64 {
                            return Err("--dial-peers must be at most 64");
                        }
                        dial_peers = count;
                    }
                    Some("--nat-pmp") => {
                        if nat_pmp.is_some() {
                            return Err("duplicate --nat-pmp");
                        }
                        nat_pmp = Some(
                            value
                                .to_str()
                                .ok_or("invalid --nat-pmp gateway")?
                                .parse()
                                .map_err(|_| "invalid --nat-pmp gateway")?,
                        );
                    }
                    Some("--socks") => {
                        if socks.is_some() {
                            return Err("duplicate --socks");
                        }
                        socks = Some(
                            value
                                .to_str()
                                .ok_or("invalid --socks address")?
                                .parse()
                                .map_err(|_| "invalid --socks address")?,
                        );
                    }
                    Some("--http") => {
                        if http.is_some() {
                            return Err("duplicate --http");
                        }
                        http = Some(
                            value
                                .to_str()
                                .ok_or("invalid --http address")?
                                .parse()
                                .map_err(|_| "invalid --http address")?,
                        );
                    }
                    Some("--sam") => {
                        if sam.is_some() {
                            return Err("duplicate --sam");
                        }
                        sam = Some(
                            value
                                .to_str()
                                .ok_or("invalid --sam address")?
                                .parse()
                                .map_err(|_| "invalid --sam address")?,
                        );
                    }
                    Some("--sam-udp") => {
                        if sam_udp.is_some() {
                            return Err("duplicate --sam-udp");
                        }
                        sam_udp = Some(
                            value
                                .to_str()
                                .ok_or("invalid --sam-udp address")?
                                .parse()
                                .map_err(|_| "invalid --sam-udp address")?,
                        );
                    }
                    Some("--i2cp") => {
                        if i2cp.is_some() {
                            return Err("duplicate --i2cp");
                        }
                        i2cp = Some(
                            value
                                .to_str()
                                .ok_or("invalid --i2cp address")?
                                .parse()
                                .map_err(|_| "invalid --i2cp address")?,
                        );
                    }
                    Some("--ssu2-listen") => {
                        if ssu2_listen.is_some() {
                            return Err("duplicate --ssu2-listen");
                        }
                        ssu2_listen = Some(
                            value
                                .to_str()
                                .ok_or("invalid --ssu2-listen address")?
                                .parse()
                                .map_err(|_| "invalid --ssu2-listen address")?,
                        );
                    }
                    Some("--ssu2-advertise") => {
                        if ssu2_advertise.is_some() {
                            return Err("duplicate --ssu2-advertise");
                        }
                        ssu2_advertise = Some(
                            value
                                .to_str()
                                .ok_or("invalid --ssu2-advertise address")?
                                .parse()
                                .map_err(|_| "invalid --ssu2-advertise address")?,
                        );
                    }
                    Some("--clients-config") => {
                        if clients_config.is_some() {
                            return Err("duplicate --clients-config");
                        }
                        let path = std::path::PathBuf::from(value);
                        if path.file_name().is_none() {
                            return Err("--clients-config must be a file path");
                        }
                        clients_config = Some(path);
                    }
                    Some("--geoip") => {
                        if geoip.is_some() {
                            return Err("duplicate --geoip");
                        }
                        let path = std::path::PathBuf::from(value);
                        if path.file_name().is_none() {
                            return Err("--geoip must be a directory path");
                        }
                        geoip = Some(path);
                    }
                    Some("--hosts") => {
                        if hosts.is_some() {
                            return Err("duplicate --hosts");
                        }
                        let path = std::path::PathBuf::from(value);
                        if path.file_name().is_none() {
                            return Err("--hosts must be a file path");
                        }
                        hosts = Some(path);
                    }
                    Some("--udp-forwarder") => {
                        if udp_forwarders.len() >= 16 {
                            return Err("too many --udp-forwarder entries");
                        }
                        let text = value.to_str().ok_or("invalid --udp-forwarder")?;
                        let mut parts = text.split(',');
                        let listen = parts
                            .next()
                            .ok_or("invalid --udp-forwarder")?
                            .parse::<std::net::SocketAddr>()
                            .map_err(|_| "invalid --udp-forwarder listen address")?;
                        let destination = parts.next().ok_or("invalid --udp-forwarder")?;
                        if destination.is_empty()
                            || destination.len() > 1024
                            || destination
                                .bytes()
                                .any(|b| b.is_ascii_control() || b == b' ')
                        {
                            return Err("invalid --udp-forwarder destination");
                        }
                        let port = parts
                            .next()
                            .ok_or("invalid --udp-forwarder")?
                            .parse::<u16>()
                            .map_err(|_| "invalid --udp-forwarder port")?;
                        if port == 0 || parts.next().is_some() {
                            return Err("invalid --udp-forwarder");
                        }
                        udp_forwarders.push(UdpForwardSpec {
                            listen,
                            destination: destination.to_owned(),
                            port,
                        });
                    }
                    Some("--i2pcontrol-tls") => {
                        if i2pcontrol_tls.is_some() {
                            return Err("duplicate --i2pcontrol-tls");
                        }
                        i2pcontrol_tls = Some(
                            value
                                .to_str()
                                .ok_or("invalid --i2pcontrol-tls address")?
                                .parse()
                                .map_err(|_| "invalid --i2pcontrol-tls address")?,
                        );
                    }
                    Some("--i2pcontrol-cert") => {
                        if i2pcontrol_cert.is_some() {
                            return Err("duplicate --i2pcontrol-cert");
                        }
                        let path = std::path::PathBuf::from(value);
                        if path.file_name().is_none() {
                            return Err("--i2pcontrol-cert must be a file path");
                        }
                        i2pcontrol_cert = Some(path);
                    }
                    Some("--i2pcontrol-key") => {
                        if i2pcontrol_key.is_some() {
                            return Err("duplicate --i2pcontrol-key");
                        }
                        let path = std::path::PathBuf::from(value);
                        if path.file_name().is_none() {
                            return Err("--i2pcontrol-key must be a file path");
                        }
                        i2pcontrol_key = Some(path);
                    }
                    _ => return Err("unknown live daemon option; use --help"),
                }
            }
            if reseed.is_some() && reseed_url.is_some() {
                return Err("--reseed and --reseed-url are mutually exclusive");
            }
            if ssu2_advertise.is_some() && ssu2_listen.is_none() {
                return Err("--ssu2-advertise requires --ssu2-listen");
            }
            if i2pcontrol_tls.is_some() && (i2pcontrol_cert.is_none() || i2pcontrol_key.is_none()) {
                return Err("--i2pcontrol-tls requires --i2pcontrol-cert and --i2pcontrol-key");
            }
            if i2pcontrol_tls.is_none() && (i2pcontrol_cert.is_some() || i2pcontrol_key.is_some()) {
                return Err("--i2pcontrol-cert/--i2pcontrol-key require --i2pcontrol-tls");
            }
            return Ok(Command::Live {
                init,
                path,
                listen,
                advertise,
                config,
                reseed,
                certs,
                dial_peers,
                nat_pmp,
                services: Box::new(LiveServices {
                    geoip,
                    socks,
                    http,
                    sam,
                    sam_udp,
                    i2cp,
                    ssu2_listen,
                    ssu2_advertise,
                    reseed_url,
                    clients_config,
                    hosts,
                    udp_forwarders,
                    i2pcontrol_tls,
                    i2pcontrol_cert,
                    i2pcontrol_key,
                }),
            });
        }
        Some(flag)
            if flag == "--init-offline"
                || flag == "--check-offline"
                || flag == "--snapshot-offline"
                || flag == "--refresh-offline"
                || flag == "--daemon-offline"
                || flag == "--daemon-init-offline" =>
        {
            let action = if flag == "--init-offline" || flag == "--daemon-init-offline" {
                Action::Init
            } else if flag == "--daemon-offline" {
                Action::Daemon { init: false }
            } else if flag == "--check-offline" {
                Action::Check
            } else if flag == "--snapshot-offline" {
                Action::Snapshot
            } else {
                Action::Refresh
            };
            let path =
                std::path::PathBuf::from(args.next().ok_or("expected an absolute directory path")?);
            if !path.is_absolute()
                || path.file_name().is_none()
                || path
                    .components()
                    .any(|c| c == std::path::Component::ParentDir)
            {
                return Err("expected an absolute directory path without parent traversal");
            }
            Command::Offline(action, path)
        }
        Some(_) => return Err("unknown argument; use --help"),
    };

    if args.next().is_some() {
        return Err("unexpected extra argument; use --help");
    }

    Ok(command)
}

#[cfg(target_os = "linux")]
fn offline(action: Action, path: &std::path::Path) -> Result<String, &'static str> {
    use ghosts_i2p::router::{Error, Router};
    use ghosts_i2p_core::{
        config::RouterConfig,
        storage::{DataDir, StorageError},
        time::{Clock, SystemClock},
    };
    let now = SystemClock::default()
        .wall()
        .map_err(|_| "wall clock unavailable")?;
    let config = RouterConfig::default();
    let storage = |error| match error {
        StorageError::AlreadyExists => "directory already exists",
        StorageError::Locked => "directory is in use",
        StorageError::InsecurePermissions => "insecure directory permissions",
        StorageError::InvalidPath => "invalid storage path or directory name",
        _ => "cannot access a valid private store",
    };
    let failure = |error| match error {
        Error::ClockRegression => "saved descriptor is ahead of the clock",
        Error::RecoveryRequired | Error::Storage(StorageError::DurabilityUnknown) => {
            "write outcome uncertain; verify the store before retrying"
        }
        Error::Storage(e) => storage(e),
        _ => "identity operation failed; verify the saved state and network",
    };
    let (router, result) = match action {
        Action::Init => {
            let parent = path.parent().ok_or("missing parent directory")?;
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or("invalid directory name")?;
            let dir = DataDir::create(parent, name).map_err(storage)?;
            (
                Router::initialize(dir, &config, now).map_err(failure)?,
                "Offline identity initialized.\n",
            )
        }
        Action::Snapshot => {
            let dir = DataDir::open(path).map_err(storage)?;
            let router = Router::resume(dir, &config, now).map_err(failure)?;
            let snapshot = router.snapshot().map_err(failure)?;
            router.shutdown();
            let date = snapshot
                .published
                .date()
                .map_err(|_| "invalid descriptor date")?;
            // Only validated numeric fields and a fixed-width ASCII date.
            return Ok(format!(
                "{{\"loaded\":true,\"network\":{},\"bytes\":{},\"published\":\"{}-{}-{}\"}}\n",
                snapshot.network,
                snapshot.bytes,
                &date[..4],
                &date[4..6],
                &date[6..]
            ));
        }
        Action::Daemon { .. } => {
            return Err("use the daemon runner");
        }
        Action::Check | Action::Refresh => {
            let dir = DataDir::open(path).map_err(storage)?;
            let mut router = Router::resume(dir, &config, now).map_err(failure)?;
            let status = if action == Action::Check {
                "Offline identity verified.\n"
            } else if router.refresh(now).map_err(failure)? {
                "Offline descriptor refreshed.\n"
            } else {
                "Offline descriptor already current.\n"
            };
            (router, status)
        }
    };
    router.shutdown();
    Ok(result.to_owned())
}
#[cfg(not(target_os = "linux"))]
fn offline(_: Action, _: &std::path::Path) -> Result<String, &'static str> {
    Err("offline storage requires Linux")
}

struct PidFile {
    path: std::path::PathBuf,
}
impl PidFile {
    fn create(path: &std::path::Path) -> Result<Self, &'static str> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if path.as_os_str().is_empty() || path.file_name().is_none() {
            return Err("invalid pidfile path");
        }
        if let Ok(metadata) = std::fs::symlink_metadata(path)
            && !metadata.file_type().is_file()
        {
            return Err("invalid pidfile path");
        }
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits())
            .open(path)
            .map_err(|_| "cannot write pidfile")?;
        file.write_all(format!("{}\n", std::process::id()).as_bytes())
            .map_err(|_| "cannot write pidfile")?;
        let _ = file.sync_all();
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        Ok(Self {
            path: path.to_path_buf(),
        })
    }
}
impl Drop for PidFile {
    fn drop(&mut self) {
        let ours = std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
            == Some(std::process::id());
        if ours {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

fn bounded_process_limit(requested: u64, hard: u64) -> Result<u64, &'static str> {
    if requested <= hard {
        Ok(requested)
    } else {
        Err("requested process limit exceeds hard limit")
    }
}

#[cfg(target_pointer_width = "32")]
fn process_limit_from_rlimit(value: u32) -> u64 {
    u64::from(value)
}

#[cfg(target_pointer_width = "64")]
fn process_limit_from_rlimit(value: u64) -> u64 {
    value
}

#[cfg(target_pointer_width = "32")]
fn process_limit_to_rlimit(value: u64) -> Result<u32, &'static str> {
    value.try_into().map_err(|_| "process limit out of range")
}

#[cfg(target_pointer_width = "64")]
fn process_limit_to_rlimit(value: u64) -> Result<u64, &'static str> {
    Ok(value)
}

fn apply_process_limits(
    config: &ghosts_i2p_core::config::RouterConfig,
) -> Result<(), &'static str> {
    use nix::sys::resource::{Resource, getrlimit, setrlimit};
    if config.limits_coresize != 0 {
        let requested = u64::from(config.limits_coresize)
            .checked_mul(1024)
            .ok_or("invalid coresize limit")?;
        let (soft, hard) = getrlimit(Resource::RLIMIT_CORE).map_err(|_| "cannot read coresize")?;
        let (soft, hard) = (
            process_limit_from_rlimit(soft),
            process_limit_from_rlimit(hard),
        );
        let target = bounded_process_limit(requested, hard)?;
        if target != soft {
            setrlimit(
                Resource::RLIMIT_CORE,
                process_limit_to_rlimit(target)?,
                process_limit_to_rlimit(hard)?,
            )
            .map_err(|_| "cannot set coresize")?;
        }
    }
    if config.limits_openfiles != 0 {
        let requested = u64::from(config.limits_openfiles);
        let (soft, hard) =
            getrlimit(Resource::RLIMIT_NOFILE).map_err(|_| "cannot read openfiles")?;
        let (soft, hard) = (
            process_limit_from_rlimit(soft),
            process_limit_from_rlimit(hard),
        );
        let target = bounded_process_limit(requested, hard)?;
        if target != soft {
            setrlimit(
                Resource::RLIMIT_NOFILE,
                process_limit_to_rlimit(target)?,
                process_limit_to_rlimit(hard)?,
            )
            .map_err(|_| "cannot set openfiles")?;
        }
    }
    Ok(())
}

fn load_parsed_tunnel_configuration(
    file: Option<&std::path::Path>,
    dir: Option<&std::path::Path>,
) -> Result<ghosts_i2p_core::config::ParsedTunnels, ghosts_i2p::live::LiveError> {
    use ghosts_i2p::live::LiveError;
    let mut combined = String::new();
    if let Some(path) = file {
        let metadata = std::fs::symlink_metadata(path).map_err(|_| LiveError::Config)?;
        if !metadata.file_type().is_file() {
            return Err(LiveError::Config);
        }
        if metadata.len() > 512 * 1024 {
            return Err(LiveError::Oversized);
        }
        combined.push_str(&std::fs::read_to_string(path).map_err(|_| LiveError::Config)?);
        combined.push('\n');
    }
    if let Some(path) = dir {
        let metadata = std::fs::symlink_metadata(path).map_err(|_| LiveError::Config)?;
        if !metadata.file_type().is_dir() {
            return Err(LiveError::Config);
        }
        let mut paths = Vec::new();
        for entry in std::fs::read_dir(path).map_err(|_| LiveError::Config)? {
            let entry = entry.map_err(|_| LiveError::Config)?;
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("conf") {
                continue;
            }
            let metadata = std::fs::symlink_metadata(&path).map_err(|_| LiveError::Config)?;
            if !metadata.file_type().is_file() || metadata.len() > 512 * 1024 {
                return Err(if metadata.len() > 512 * 1024 {
                    LiveError::Oversized
                } else {
                    LiveError::Config
                });
            }
            paths.push((path, metadata.len()));
            if paths.len() > 128 {
                return Err(LiveError::Oversized);
            }
        }
        paths.sort_by(|left, right| left.0.cmp(&right.0));
        let mut total = combined.len() as u64;
        for (path, length) in paths {
            total = total.checked_add(length).ok_or(LiveError::Oversized)?;
            if total > 512 * 1024 {
                return Err(LiveError::Oversized);
            }
            combined.push_str(&std::fs::read_to_string(&path).map_err(|_| LiveError::Config)?);
            combined.push('\n');
        }
    }
    ghosts_i2p_core::config::parse_tunnels_config(
        &combined,
        ghosts_i2p_core::config::ParseLimits::default(),
    )
    .map_err(|_| LiveError::Config)
}

#[cfg(test)]
fn load_tunnel_configuration(
    file: Option<&std::path::Path>,
    dir: Option<&std::path::Path>,
) -> Result<Vec<ghosts_i2p_core::config::TunnelSpec>, ghosts_i2p::live::LiveError> {
    let parsed = load_parsed_tunnel_configuration(file, dir)?;
    if !parsed.torrents.is_empty() {
        return Err(ghosts_i2p::live::LiveError::Config);
    }
    Ok(parsed.tcp)
}

fn ensure_shared_service_destination(
    node: &mut ghosts_i2p::live::LiveNode,
    shared: &mut Option<ghosts_i2p_core::wire::Hash32>,
    options: &ghosts_i2p_core::config::DestinationOptions,
) -> Result<ghosts_i2p_core::wire::Hash32, ghosts_i2p::live::LiveError> {
    if let Some(destination) = *shared {
        return Ok(destination);
    }
    let destination = node.ensure_local_destination()?;
    node.set_destination_policy(destination, options.clone())?;
    *shared = Some(destination);
    Ok(destination)
}

fn configured_service_destination(
    node: &mut ghosts_i2p::live::LiveNode,
    keys: &str,
    options: &ghosts_i2p_core::config::DestinationOptions,
    shared: &mut Option<ghosts_i2p_core::wire::Hash32>,
    shared_options: &ghosts_i2p_core::config::DestinationOptions,
) -> Result<ghosts_i2p_core::wire::Hash32, ghosts_i2p::live::LiveError> {
    if keys == "shareddest" {
        return ensure_shared_service_destination(node, shared, shared_options);
    }
    let destination = if keys.is_empty() || keys.starts_with("transient") {
        node.create_transient_local_destination()?
    } else {
        node.load_destination_key_file(std::path::Path::new(keys))?
    };
    node.set_destination_policy(destination, options.clone())?;
    Ok(destination)
}

#[cfg(target_os = "linux")]
fn register_sigtstp_handlers()
-> Result<std::sync::Arc<std::sync::atomic::AtomicUsize>, &'static str> {
    use signal_hook::consts::{SIGCONT, SIGTSTP};
    use std::sync::{Arc, atomic::AtomicUsize};
    let state = Arc::new(AtomicUsize::new(1));
    signal_hook::flag::register_usize(SIGTSTP, Arc::clone(&state), 0)
        .map_err(|_| "cannot register SIGTSTP handler")?;
    signal_hook::flag::register_usize(SIGCONT, Arc::clone(&state), 1)
        .map_err(|_| "cannot register SIGCONT handler")?;
    Ok(state)
}

fn pick_interface_address(
    entries: &[(String, std::net::IpAddr)],
    name: &str,
    ipv6: bool,
) -> Option<std::net::IpAddr> {
    entries.iter().find_map(|(interface, address)| {
        (interface == name && address.is_ipv6() == ipv6).then_some(*address)
    })
}

fn interface_address(name: &str, ipv6: bool) -> Option<std::net::IpAddr> {
    let entries: Vec<(String, std::net::IpAddr)> = nix::ifaddrs::getifaddrs()
        .ok()?
        .filter_map(|entry| {
            let address = entry.address?;
            let ip = if let Some(v4) = address.as_sockaddr_in() {
                std::net::IpAddr::V4(v4.ip())
            } else {
                std::net::IpAddr::V6(address.as_sockaddr_in6()?.ip())
            };
            Some((entry.interface_name, ip))
        })
        .collect();
    pick_interface_address(&entries, name, ipv6)
}

fn load_reseed_trust(
    certs: Option<&std::path::Path>,
) -> Result<ghosts_i2p_netdb::reseed::TrustStore, ghosts_i2p_netdb::reseed::ReseedError> {
    ghosts_i2p_netdb::reseed::TrustStore::load_directory_or_bundled(certs)
}

fn reseed_mirror_su3_url(base: &str) -> String {
    if base
        .rsplit('/')
        .next()
        .is_some_and(|name| name.ends_with(".su3"))
    {
        base.to_owned()
    } else if base.ends_with('/') {
        format!("{base}i2pseeds.su3")
    } else {
        format!("{base}/i2pseeds.su3")
    }
}

fn reseed_fetch_policy(follow_redirects: bool) -> ghosts_i2p_netdb::reseed::FetchPolicy {
    let mut policy = ghosts_i2p_netdb::reseed::FetchPolicy::default();
    if follow_redirects {
        policy.max_redirects = 3;
        policy.allow_cross_host_redirects = true;
    } else {
        policy.max_redirects = 0;
        policy.allow_cross_host_redirects = false;
    }
    policy
}

fn main() -> ExitCode {
    let command = match parse_command(std::env::args_os().skip(1)) {
        Ok(command) => command,
        Err(message) => {
            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {message}");
            return ExitCode::from(2);
        }
    };

    let output = match command {
        Command::Help => HELP.to_owned(),
        Command::Version => format!("ghosts-i2p {}\n", env!("CARGO_PKG_VERSION")),
        Command::Status => {
            #[cfg(target_os = "linux")]
            {
                match ghosts_i2p_client::daemon_client::DaemonClient::default_socket()
                    .and_then(|client| client.runtime_status())
                {
                    Ok(status) => format!(
                        "Ghosts-I2P {} ({})\nuptime: {}s\npeers: {} (NTCP2 {})\noutbound tunnels: {} (pending {})\ninbound tunnels: {} (pending {})\nNetDb routers: {}\nstreams: {}\nclient listeners: {} (connections {})\nSOCKS: {}  HTTP proxy: {}  SAM: {}  I2CP: {}  SSU2: {}\naddress book entries: {}\nbandwidth: {} KiB/s\n",
                        status.version,
                        status.status,
                        status.uptime_seconds,
                        status.peers,
                        status.ntcp_connections,
                        status.outbound_tunnels,
                        status.outbound_tunnel_pending,
                        status.inbound_tunnels,
                        status.inbound_tunnel_pending,
                        status.netdb_routers,
                        status.streams,
                        status.client_listeners,
                        status.client_connections,
                        status.socks,
                        status.http_proxy,
                        status.sam,
                        status.i2cp,
                        status.ssu2_enabled,
                        status.address_book_entries,
                        status.bandwidth_kbps,
                    ),
                    Err(_) => format!("{STATUS}No running daemon on the default control socket.\n"),
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                STATUS.to_owned()
            }
        }
        Command::Stop => {
            #[cfg(target_os = "linux")]
            {
                let result = ghosts_i2p_client::daemon_client::DaemonClient::default_socket()
                    .and_then(|client| client.shutdown());
                if result.is_err() {
                    let _ = writeln!(
                        io::stderr().lock(),
                        "ghosts-i2p: cannot send shutdown request"
                    );
                    return ExitCode::FAILURE;
                }
                "Shutdown requested.\n".to_owned()
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: unsupported platform");
                return ExitCode::FAILURE;
            }
        }
        Command::Restart => {
            #[cfg(target_os = "linux")]
            {
                let result = ghosts_i2p_client::daemon_client::DaemonClient::default_socket()
                    .and_then(|client| client.restart());
                if result.is_err() {
                    let _ = writeln!(
                        io::stderr().lock(),
                        "ghosts-i2p: cannot send restart request"
                    );
                    return ExitCode::FAILURE;
                }
                "Restart requested.\n".to_owned()
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: unsupported platform");
                return ExitCode::FAILURE;
            }
        }
        Command::InstallUser {
            listen,
            advertise,
            geoip,
            enable,
        } => {
            #[cfg(target_os = "linux")]
            {
                let config_home = std::env::var_os("XDG_CONFIG_HOME")
                    .map(std::path::PathBuf::from)
                    .or_else(|| {
                        std::env::var_os("HOME")
                            .map(|home| std::path::PathBuf::from(home).join(".config"))
                    })
                    .unwrap_or_default();
                let data_home = std::env::var_os("XDG_DATA_HOME")
                    .map(std::path::PathBuf::from)
                    .or_else(|| {
                        std::env::var_os("HOME")
                            .map(|home| std::path::PathBuf::from(home).join(".local/share"))
                    })
                    .unwrap_or_default();
                if config_home.as_os_str().is_empty() || data_home.as_os_str().is_empty() {
                    let _ = writeln!(
                        io::stderr().lock(),
                        "ghosts-i2p: HOME or XDG_CONFIG_HOME/XDG_DATA_HOME required"
                    );
                    return ExitCode::FAILURE;
                }
                let daemon_binary = match std::env::current_exe() {
                    Ok(path) => path,
                    Err(_) => {
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: cannot locate binary");
                        return ExitCode::FAILURE;
                    }
                };
                let ui_binary = daemon_binary
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .join("ghosts-i2p-ui");
                if !ui_binary.is_file() {
                    let _ = writeln!(
                        io::stderr().lock(),
                        "ghosts-i2p: ghosts-i2p-ui binary not found next to ghosts-i2p (build workspace first)"
                    );
                    return ExitCode::FAILURE;
                }
                match ghosts_i2p::install::install_user(&ghosts_i2p::install::InstallOptions {
                    daemon_binary,
                    ui_binary,
                    config_home,
                    data_home,
                    listen,
                    advertise,
                    geoip,
                    enable,
                }) {
                    Ok(report) => {
                        let mut out = String::new();
                        out.push_str("Ghosts-I2P installed for current user.\n");
                        out.push_str(&format!("  config:    {}\n", report.config_path.display()));
                        out.push_str(&format!("  data:      {}\n", report.store_path.display()));
                        out.push_str(&format!("  service:   {}\n", report.unit_path.display()));
                        out.push_str(&format!("  launcher:  {}\n", report.desktop_path.display()));
                        out.push_str(&format!(
                            "  autostart: {}\n",
                            report.autostart_path.display()
                        ));
                        out.push_str(&format!(
                            "  identity:  {}\n",
                            if report.initialized {
                                "initialized"
                            } else {
                                "existing store kept"
                            }
                        ));
                        out.push_str(&format!(
                            "  service active: {}\n",
                            if report.enabled { "yes" } else { "no" }
                        ));
                        for warning in &report.warnings {
                            out.push_str(&format!("  note: {warning}\n"));
                        }
                        out.push_str(
                            "Open Ghosts-I2P UI from your application menu or autostart entry.\n",
                        );
                        out
                    }
                    Err(error) => {
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (listen, advertise, geoip, enable);
                let _ = writeln!(
                    io::stderr().lock(),
                    "ghosts-i2p: install-user requires Linux"
                );
                return ExitCode::FAILURE;
            }
        }
        Command::PrepareLive { path, config } => {
            #[cfg(target_os = "linux")]
            {
                let path = match path {
                    Some(path) => path,
                    None => match ghosts_i2p_client::paths::default_store_path() {
                        Ok(path) => path,
                        Err(error) => {
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                    },
                };
                let config_path = match config {
                    Some(path) => path,
                    None => match ghosts_i2p_client::paths::default_config_path() {
                        Ok(path) => path,
                        Err(error) => {
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                    },
                };
                match ghosts_i2p::install::prepare_live_store(&config_path, &path) {
                    Ok(report) => {
                        let mut out = String::new();
                        out.push_str("Ghosts-I2P live store prepared.\n");
                        out.push_str(&format!(
                            "  config: {}{}\n",
                            report.config_path.display(),
                            if report.config_created {
                                " (created)"
                            } else {
                                ""
                            }
                        ));
                        out.push_str(&format!(
                            "  data:   {}{}\n",
                            report.store_path.display(),
                            if report.store_initialized {
                                " (initialized)"
                            } else {
                                " (existing)"
                            }
                        ));
                        out
                    }
                    Err(error) => {
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (path, config);
                let _ = writeln!(
                    io::stderr().lock(),
                    "ghosts-i2p: prepare-live requires Linux"
                );
                return ExitCode::FAILURE;
            }
        }
        Command::CheckConfig => {
            use ghosts_i2p_core::config::{ParseLimits, RouterConfig};
            if let Err(e) = RouterConfig::from_reader(io::stdin().lock(), ParseLimits::default()) {
                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {e}");
                return ExitCode::FAILURE;
            }
            "Main configuration validated offline.\n".to_owned()
        }
        Command::Offline(Action::Daemon { init }, path) => {
            #[cfg(target_os = "linux")]
            {
                use ghosts_i2p::daemon::{Daemon, bind_control_socket, remove_control_socket};
                use ghosts_i2p_core::{config::RouterConfig, storage::DataDir};
                let config = RouterConfig::default();
                let parent = match path.parent() {
                    Some(parent) => parent,
                    None => {
                        let _ =
                            writeln!(io::stderr().lock(), "ghosts-i2p: missing parent directory");
                        return ExitCode::FAILURE;
                    }
                };
                let name = match path.file_name().and_then(|n| n.to_str()) {
                    Some(name) => name,
                    None => {
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: invalid directory name");
                        return ExitCode::FAILURE;
                    }
                };
                let daemon = if init {
                    Daemon::initialize(
                        parent,
                        name,
                        &config,
                        std::env::var("GHOSTS_I2P_CONTROL_PASSWORD").ok().as_deref(),
                    )
                } else {
                    match DataDir::open(&path) {
                        Ok(dir) => Daemon::resume(
                            dir,
                            &config,
                            std::env::var("GHOSTS_I2P_CONTROL_PASSWORD").ok().as_deref(),
                        ),
                        Err(error) => {
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: daemon: {error:?}");
                            return ExitCode::FAILURE;
                        }
                    }
                };
                let daemon = match daemon {
                    Ok(daemon) => daemon,
                    Err(error) => {
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                        return ExitCode::FAILURE;
                    }
                };
                let socket_base = match ghosts_i2p_client::paths::control_socket_base() {
                    Ok(base) => base,
                    Err(_) => {
                        let _ = writeln!(
                            io::stderr().lock(),
                            "ghosts-i2p: XDG_RUNTIME_DIR or GHOSTS_I2P_CONTROL_SOCKET required"
                        );
                        return ExitCode::FAILURE;
                    }
                };
                let listener = match bind_control_socket(&socket_base) {
                    Ok(listener) => listener,
                    Err(error) => {
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                        return ExitCode::FAILURE;
                    }
                };
                let result = daemon.serve(listener, None);
                remove_control_socket(&socket_base);
                match result {
                    Ok(report) => {
                        let message = format!(
                            "Daemon stopped: {} connections, {} requests, shutdown_requested={}, restart_requested={}.
",
                            report.connections,
                            report.requests,
                            report.shutdown_requested,
                            report.restart_requested
                        );
                        if report.restart_requested {
                            let _ = io::stdout().lock().write_all(message.as_bytes());
                            return ExitCode::from(RESTART_EXIT_CODE);
                        }
                        message
                    }
                    Err(error) => {
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (init, path);
                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: daemon requires Linux");
                return ExitCode::FAILURE;
            }
        }
        Command::Live {
            init,
            path,
            listen,
            advertise,
            config,
            reseed,
            certs,
            dial_peers,
            nat_pmp,
            services,
        } => {
            #[cfg(target_os = "linux")]
            {
                let LiveServices {
                    geoip,
                    socks,
                    http,
                    sam,
                    sam_udp,
                    i2cp,
                    ssu2_listen,
                    ssu2_advertise,
                    reseed_url,
                    clients_config,
                    hosts,
                    udp_forwarders,
                    i2pcontrol_tls,
                    i2pcontrol_cert,
                    i2pcontrol_key,
                } = *services;
                use ghosts_i2p::{
                    control::Control,
                    daemon::{bind_control_socket, remove_control_socket},
                    live::{LiveNode, LiveSettings},
                    router::Router,
                };
                use ghosts_i2p_core::{
                    config::{ParseLimits, RouterConfig},
                    storage::DataDir,
                    time::{Clock, SystemClock},
                };
                use std::time::Duration;
                let using_default_paths = path.is_none() && config.is_none();
                let store_path = match path {
                    Some(path) => path,
                    None => match ghosts_i2p_client::paths::default_store_path() {
                        Ok(path) => path,
                        Err(error) => {
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                    },
                };
                let default_config_path = if config.is_none() {
                    match ghosts_i2p_client::paths::default_config_path() {
                        Ok(path) => Some(path),
                        Err(error) => {
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    None
                };
                let mut init = init;
                if using_default_paths {
                    let Some(config_path) = default_config_path.as_deref() else {
                        let _ = writeln!(
                            io::stderr().lock(),
                            "ghosts-i2p: missing default live config path"
                        );
                        return ExitCode::FAILURE;
                    };
                    if (init || !store_path.exists() || !config_path.is_file())
                        && let Err(error) =
                            ghosts_i2p::install::prepare_live_store(config_path, &store_path)
                    {
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                        return ExitCode::FAILURE;
                    }
                    // Default paths are idempotently prepared above; always open
                    // the existing store rather than creating it a second time.
                    init = false;
                }
                let live_config_path = config
                    .or_else(|| default_config_path.filter(|config_path| config_path.is_file()));
                let config = match &live_config_path {
                    Some(config_path) => {
                        let metadata = match std::fs::metadata(config_path) {
                            Ok(metadata) if metadata.len() <= 65_536 => metadata,
                            _ => {
                                let _ = writeln!(
                                    io::stderr().lock(),
                                    "ghosts-i2p: unusable live config file"
                                );
                                return ExitCode::FAILURE;
                            }
                        };
                        let _ = metadata;
                        let text = match std::fs::read_to_string(config_path) {
                            Ok(text) => text,
                            Err(_) => {
                                let _ = writeln!(
                                    io::stderr().lock(),
                                    "ghosts-i2p: cannot read live config file"
                                );
                                return ExitCode::FAILURE;
                            }
                        };
                        match RouterConfig::load(&text, &[], ParseLimits::default()) {
                            Ok(config) => config,
                            Err(error) => {
                                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    None => RouterConfig::default(),
                };
                let mut config = config;
                if config.ipv4
                    && config.address4.is_none()
                    && let Some(name) = config.ifname4.as_deref().or(config.ifname.as_deref())
                {
                    match interface_address(name, false) {
                        Some(std::net::IpAddr::V4(address)) => config.address4 = Some(address),
                        _ => {
                            let _ = writeln!(
                                io::stderr().lock(),
                                "ghosts-i2p: network interface has no IPv4 address"
                            );
                            return ExitCode::FAILURE;
                        }
                    }
                }
                if config.ipv6
                    && !config.ipv4
                    && config.address6.is_none()
                    && let Some(name) = config.ifname6.as_deref().or(config.ifname.as_deref())
                {
                    match interface_address(name, true) {
                        Some(std::net::IpAddr::V6(address)) => config.address6 = Some(address),
                        _ => {
                            let _ = writeln!(
                                io::stderr().lock(),
                                "ghosts-i2p: network interface has no IPv6 address"
                            );
                            return ExitCode::FAILURE;
                        }
                    }
                }
                let cli_advertise = advertise.is_some();
                let configured_public =
                    config
                        .host
                        .map(|host| (host, config.host_port))
                        .or_else(|| {
                            if config.nat {
                                None
                            } else if config.ipv4 {
                                config
                                    .address4
                                    .map(|host| (std::net::IpAddr::V4(host), None))
                            } else {
                                config
                                    .address6
                                    .map(|host| (std::net::IpAddr::V6(host), None))
                            }
                        });
                let advertise = advertise.or_else(|| {
                    configured_public.map(|(host, public_port)| {
                        std::net::SocketAddr::new(host, public_port.unwrap_or(0))
                    })
                });
                if init
                    && !config.stan
                    && !config.upnp_enabled
                    && config.ntcp2_enabled
                    && config.ntcp2_published
                    && config.ntcp2_proxy.is_none()
                    && advertise.is_none()
                {
                    let _ = writeln!(
                        io::stderr().lock(),
                        "ghosts-i2p: --advertise HOST:PORT or host= is required with --daemon-init-live"
                    );
                    return ExitCode::FAILURE;
                }
                if let Err(error) = apply_process_limits(&config) {
                    let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                    return ExitCode::FAILURE;
                }
                if config.daemon
                    && let Err(error) = nix::unistd::daemon(false, false)
                {
                    let _ = writeln!(io::stderr().lock(), "ghosts-i2p: daemonize failed: {error}");
                    return ExitCode::FAILURE;
                }
                let now = match SystemClock::default().wall() {
                    Ok(now) => now,
                    Err(_) => {
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: wall clock unavailable");
                        return ExitCode::FAILURE;
                    }
                };
                let router = if init {
                    let parent = match store_path.parent() {
                        Some(parent) => parent,
                        None => {
                            let _ = writeln!(
                                io::stderr().lock(),
                                "ghosts-i2p: missing parent directory"
                            );
                            return ExitCode::FAILURE;
                        }
                    };
                    let name = match store_path.file_name().and_then(|n| n.to_str()) {
                        Some(name) => name,
                        None => {
                            let _ =
                                writeln!(io::stderr().lock(), "ghosts-i2p: invalid directory name");
                            return ExitCode::FAILURE;
                        }
                    };
                    match DataDir::create(parent, name) {
                        Ok(dir) => match Router::initialize(dir, &config, now) {
                            Ok(router) => router,
                            Err(error) => {
                                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                return ExitCode::FAILURE;
                            }
                        },
                        Err(error) => {
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    match DataDir::open(&store_path) {
                        Ok(dir) => match Router::resume(dir, &config, now) {
                            Ok(router) => router,
                            Err(error) => {
                                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                return ExitCode::FAILURE;
                            }
                        },
                        Err(error) => {
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                    }
                };
                let ntcp_enabled = listen.is_some() || config.ntcp2_enabled;
                let port = if config.ntcp2_port != 0 {
                    config.ntcp2_port
                } else {
                    default_router_port(config.port, config.host_port)
                };
                let bind_ip = if config.ipv4 {
                    config
                        .address4
                        .map(std::net::IpAddr::V4)
                        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
                } else {
                    config
                        .address6
                        .map(std::net::IpAddr::V6)
                        .unwrap_or(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED))
                };
                let listen = listen.unwrap_or_else(|| std::net::SocketAddr::new(bind_ip, port));
                let advertise = advertise.map(|address| {
                    if address.is_ipv6() && !config.ntcp2_addressv6.is_unspecified() {
                        std::net::SocketAddr::new(
                            std::net::IpAddr::V6(config.ntcp2_addressv6),
                            address.port(),
                        )
                    } else {
                        address
                    }
                });
                let ssu2_port = if config.ssu2_port != 0 {
                    config.ssu2_port
                } else if config.port != 0 {
                    config.port
                } else {
                    port
                };
                let ssu2_listen = ssu2_listen.or_else(|| {
                    config
                        .ssu2_enabled
                        .then(|| std::net::SocketAddr::new(bind_ip, ssu2_port))
                });
                let ssu2_advertise = ssu2_advertise.or_else(|| {
                    (config.ssu2_enabled && config.ssu2_published)
                        .then_some(advertise)
                        .flatten()
                        .map(|address| {
                            let port = if !cli_advertise && config.host_port.is_some() {
                                address.port()
                            } else {
                                0
                            };
                            std::net::SocketAddr::new(address.ip(), port)
                        })
                });
                let mut control = match std::env::var("GHOSTS_I2P_CONTROL_PASSWORD").ok() {
                    Some(password) => Control::new(password),
                    None if config.i2pcontrol_enabled => {
                        Control::new(config.i2pcontrol_password.clone())
                    }
                    None => Control::local(),
                };
                let log_result = match config.log_destination {
                    ghosts_i2p_core::config::LogDestination::Default => {
                        match config.log_file.clone() {
                            Some(logfile) => control.set_log_file(&logfile, config.log_clftime),
                            None => {
                                control.set_log_stdout(config.log_clftime);
                                Ok(())
                            }
                        }
                    }
                    ghosts_i2p_core::config::LogDestination::Stdout => {
                        control.set_log_stdout(config.log_clftime);
                        Ok(())
                    }
                    ghosts_i2p_core::config::LogDestination::File => {
                        match config.log_file.clone() {
                            Some(logfile) => control.set_log_file(&logfile, config.log_clftime),
                            None => Err("log=file requires logfile"),
                        }
                    }
                    ghosts_i2p_core::config::LogDestination::Syslog => {
                        control.set_log_syslog(config.log_clftime)
                    }
                };
                if let Err(error) = log_result {
                    let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                    return ExitCode::FAILURE;
                }
                let effective_certs = certs.clone().or_else(|| config.certs_dir.clone());
                let reseed_policy = reseed_fetch_policy(config.reseed_follow_redirects);
                let sigtstp_state = if config.unix_handle_sigtstp {
                    match register_sigtstp_handlers() {
                        Ok(state) => Some(state),
                        Err(error) => {
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    None
                };
                let settings = LiveSettings {
                    listen,
                    advertised: advertise,
                    ntcp_enabled,
                    ntcp_published: config.ntcp2_published
                        && !config.stan
                        && config.ntcp2_proxy.is_none(),
                    geoip_dir: geoip,
                    ssu2_listen,
                    ssu2_advertised: ssu2_advertise,
                    ssu2_published: config.ssu2_published && !config.stan,
                    ssu2_mtu4: (config.ssu2_mtu4 != 0).then_some(config.ssu2_mtu4),
                    ssu2_mtu6: (config.ssu2_mtu6 != 0).then_some(config.ssu2_mtu6),
                    ssu2_firewalled4: config.ssu2_firewalled4,
                    ssu2_firewalled6: config.ssu2_firewalled6,
                    tunnel_quantity: usize::from(config.outbound_quantity),
                    tunnel_hops: usize::from(config.outbound_length),
                    accept_transit: true,
                    inbound_quantity: usize::from(config.inbound_quantity),
                    inbound_hops: usize::from(config.inbound_length),
                    auto_dial: dial_peers,
                    sigtstp_state,
                    cache_save_interval: std::time::Duration::from_secs(u64::from(
                        config.persist_netdb_interval_seconds,
                    )),
                    config_path: live_config_path,
                    certs_dir: effective_certs.clone(),
                    ..LiveSettings::default()
                };
                let mut node = match LiveNode::new(router, &config, settings, Some(control)) {
                    Ok(node) => node,
                    Err(error) => {
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                        return ExitCode::FAILURE;
                    }
                };
                let _pidfile = if let Some(path) = config.pid_file.clone() {
                    match PidFile::create(&path) {
                        Ok(pidfile) => Some(pidfile),
                        Err(error) => {
                            node.shutdown();
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                    }
                } else {
                    None
                };
                let control_tls = match i2pcontrol_tls {
                    Some(addr) => Some((
                        addr,
                        i2pcontrol_cert
                            .clone()
                            .ok_or(ghosts_i2p::live::LiveError::Config),
                        i2pcontrol_key
                            .clone()
                            .ok_or(ghosts_i2p::live::LiveError::Config),
                    )),
                    None if config.i2pcontrol_enabled => {
                        let resolve_control_path = |control_path: &std::path::Path| {
                            if control_path.is_absolute() {
                                control_path.to_path_buf()
                            } else {
                                store_path.join(control_path)
                            }
                        };
                        Some((
                            std::net::SocketAddr::new(
                                config.i2pcontrol_address,
                                config.i2pcontrol_port,
                            ),
                            Ok(resolve_control_path(&config.i2pcontrol_cert)),
                            Ok(resolve_control_path(&config.i2pcontrol_key)),
                        ))
                    }
                    None => None,
                };
                if let Some((addr, cert_path, key_path)) = control_tls {
                    let loaded = (|| -> Result<(), ghosts_i2p::live::LiveError> {
                        let cert_path = cert_path?;
                        let key_path = key_path?;
                        let read_pem = |path: &std::path::Path| {
                            let metadata = std::fs::metadata(path)
                                .map_err(|_| ghosts_i2p::live::LiveError::Config)?;
                            if metadata.len() > 128 * 1024 {
                                return Err(ghosts_i2p::live::LiveError::Oversized);
                            }
                            std::fs::read_to_string(path)
                                .map_err(|_| ghosts_i2p::live::LiveError::Config)
                        };
                        let cert = read_pem(&cert_path)?;
                        let key = read_pem(&key_path)?;
                        node.enable_control_tls(addr, &cert, &key)?;
                        Ok(())
                    })();
                    if let Err(error) = loaded {
                        node.shutdown();
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                        return ExitCode::FAILURE;
                    }
                }
                let sam = sam.or_else(|| {
                    config
                        .sam_enabled
                        .then(|| std::net::SocketAddr::new(config.sam_address, config.sam_port))
                });
                let sam_udp = sam_udp.or_else(|| {
                    (config.sam_enabled && config.sam_udp_port != 0)
                        .then(|| std::net::SocketAddr::new(config.sam_address, config.sam_udp_port))
                });
                let socks_from_config = socks.is_none() && config.socksproxy_enabled;
                let socks = socks.or_else(|| {
                    config.socksproxy_enabled.then(|| {
                        std::net::SocketAddr::new(config.socksproxy_address, config.socksproxy_port)
                    })
                });
                let http_from_config = http.is_none() && config.httpproxy_enabled;
                let http = http.or_else(|| {
                    config.httpproxy_enabled.then(|| {
                        std::net::SocketAddr::new(config.httpproxy_address, config.httpproxy_port)
                    })
                });
                let i2cp = i2cp.or_else(|| {
                    config
                        .i2cp_enabled
                        .then(|| std::net::SocketAddr::new(config.i2cp_address, config.i2cp_port))
                });
                if socks.is_some()
                    || http.is_some()
                    || sam.is_some()
                    || sam_udp.is_some()
                    || i2cp.is_some()
                {
                    let enabled = (|| -> Result<(), ghosts_i2p::live::LiveError> {
                        let mut shared = None;
                        if let Some(addr) = socks {
                            let destination = if socks_from_config {
                                configured_service_destination(
                                    &mut node,
                                    &config.socksproxy_keys,
                                    &config.socksproxy_destination,
                                    &mut shared,
                                    &config.shareddest_destination,
                                )?
                            } else {
                                ensure_shared_service_destination(
                                    &mut node,
                                    &mut shared,
                                    &config.shareddest_destination,
                                )?
                            };
                            node.enable_socks_proxy(addr, destination)?;
                            if socks_from_config
                                && config.socksproxy_close_idle_ms > 0
                                && config.socksproxy_keys != "shareddest"
                            {
                                node.configure_destination_idle(
                                    destination,
                                    config.socksproxy_close_idle_ms,
                                    config.socksproxy_new_dest_on_resume,
                                )?;
                            }
                        }
                        if let Some(addr) = http {
                            let destination = if http_from_config {
                                configured_service_destination(
                                    &mut node,
                                    &config.httpproxy_keys,
                                    &config.httpproxy_destination,
                                    &mut shared,
                                    &config.shareddest_destination,
                                )?
                            } else {
                                ensure_shared_service_destination(
                                    &mut node,
                                    &mut shared,
                                    &config.shareddest_destination,
                                )?
                            };
                            node.enable_http_proxy(addr, destination)?;
                            if http_from_config
                                && config.httpproxy_close_idle_ms > 0
                                && config.httpproxy_keys != "shareddest"
                            {
                                node.configure_destination_idle(
                                    destination,
                                    config.httpproxy_close_idle_ms,
                                    config.httpproxy_new_dest_on_resume,
                                )?;
                            }
                        }
                        let destination = if sam.is_some() || sam_udp.is_some() || i2cp.is_some() {
                            Some(ensure_shared_service_destination(
                                &mut node,
                                &mut shared,
                                &config.shareddest_destination,
                            )?)
                        } else {
                            None
                        };
                        if let Some(addr) = sam {
                            node.enable_sam(
                                addr,
                                destination.ok_or(ghosts_i2p::live::LiveError::Config)?,
                            )?;
                        }
                        if let Some(addr) = sam_udp {
                            node.enable_sam_udp(
                                addr,
                                destination.ok_or(ghosts_i2p::live::LiveError::Config)?,
                            )?;
                        }
                        if let Some(addr) = i2cp {
                            node.enable_i2cp(
                                addr,
                                destination.ok_or(ghosts_i2p::live::LiveError::Config)?,
                            )?;
                        }
                        Ok(())
                    })();
                    if let Err(error) = enabled {
                        node.shutdown();
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                        return ExitCode::FAILURE;
                    }
                }
                if config.bob_enabled
                    && let Err(error) = node.enable_bob(std::net::SocketAddr::new(
                        config.bob_address,
                        config.bob_port,
                    ))
                {
                    node.shutdown();
                    let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                    return ExitCode::FAILURE;
                }
                let hosts_path = hosts.or_else(|| {
                    config
                        .addressbook_enabled
                        .then(|| config.addressbook_hostsfile.clone())
                        .flatten()
                });
                if let Some(hosts_path) = hosts_path
                    && let Err(error) = node.load_hosts_file(&hosts_path)
                {
                    node.shutdown();
                    let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                    return ExitCode::FAILURE;
                }
                let tunnel_file = clients_config.as_deref().or(config.tun_conf.as_deref());
                let loaded = (|| -> Result<usize, ghosts_i2p::live::LiveError> {
                    let parsed = load_parsed_tunnel_configuration(
                        tunnel_file,
                        config.tunnels_dir.as_deref(),
                    )?;
                    let applied = node.apply_tunnel_specs(&parsed.tcp)?;
                    node.enable_torrent_specs(&parsed.torrents)?;
                    Ok(applied)
                })();
                if let Err(error) = loaded {
                    node.shutdown();
                    let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                    return ExitCode::FAILURE;
                }
                for spec in udp_forwarders {
                    if let Err(error) =
                        node.enable_udp_forwarder_spec(spec.listen, &spec.destination, spec.port)
                    {
                        node.shutdown();
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                        return ExitCode::FAILURE;
                    }
                }
                let mut upnp_ready = false;
                if config.upnp_enabled {
                    match node.enable_upnp_discovered(&config.upnp_name, 3600) {
                        Ok(()) => upnp_ready = true,
                        Err(error) => {
                            node.log_event(
                                "warn",
                                "nat",
                                format!(
                                    "UPnP unavailable ({error}); trying NAT-PMP/continuing without port mapping"
                                ),
                            );
                        }
                    }
                }
                if let Some(gateway) = nat_pmp {
                    if let Err(error) = node.enable_nat_pmp_udp(gateway, 3600) {
                        node.log_event(
                            "warn",
                            "nat",
                            format!(
                                "NAT-PMP unavailable ({error}); continuing without port mapping"
                            ),
                        );
                    }
                } else if config.nat
                    && config.upnp_enabled
                    && !upnp_ready
                    && let Some(gateway) = ghosts_i2p::nat::default_ipv4_gateway()
                    && let Err(error) = node.enable_nat_pmp_udp(gateway, 3600)
                {
                    node.log_event(
                        "warn",
                        "nat",
                        format!(
                            "automatic NAT-PMP unavailable ({error}); continuing without port mapping"
                        ),
                    );
                }
                let should_reseed = node.router_count() < usize::from(config.reseed_threshold);
                if should_reseed {
                    if let Some(url) = reseed_url {
                        let trust = match load_reseed_trust(effective_certs.as_deref()) {
                            Ok(trust) => trust,
                            Err(error) => {
                                node.shutdown();
                                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                return ExitCode::FAILURE;
                            }
                        };
                        match node.import_reseed_url(
                            &url,
                            &trust,
                            &ghosts_i2p_netdb::reseed::ReseedLimits::default(),
                            &reseed_policy,
                            config.reseed_proxy.as_deref(),
                        ) {
                            Ok(count) => node.log_event(
                                "info",
                                "reseed",
                                format!("imported {count} routers from {url}"),
                            ),
                            Err(error) => {
                                node.shutdown();
                                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                return ExitCode::FAILURE;
                            }
                        }
                        if let Err(error) = node.connect_known_peers(dial_peers) {
                            node.shutdown();
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                    } else if let Some(reseed_path) = reseed {
                        let metadata = match std::fs::metadata(&reseed_path) {
                            Ok(metadata) if metadata.len() <= 129 * 1024 * 1024 => metadata,
                            _ => {
                                node.shutdown();
                                let _ = writeln!(
                                    io::stderr().lock(),
                                    "ghosts-i2p: unusable reseed SU3 file"
                                );
                                return ExitCode::FAILURE;
                            }
                        };
                        let _ = metadata;
                        let bytes = match std::fs::read(&reseed_path) {
                            Ok(bytes) => bytes,
                            Err(_) => {
                                node.shutdown();
                                let _ = writeln!(
                                    io::stderr().lock(),
                                    "ghosts-i2p: cannot read reseed SU3 file"
                                );
                                return ExitCode::FAILURE;
                            }
                        };
                        let trust = match load_reseed_trust(effective_certs.as_deref()) {
                            Ok(trust) => trust,
                            Err(error) => {
                                node.shutdown();
                                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                return ExitCode::FAILURE;
                            }
                        };
                        if let Err(error) = node.import_su3(
                            &bytes,
                            &trust,
                            &ghosts_i2p_netdb::reseed::ReseedLimits::default(),
                        ) {
                            node.shutdown();
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                        if let Err(error) = node.connect_known_peers(dial_peers) {
                            node.shutdown();
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                    } else if let Some(reseed_source) = config.reseed_file.clone() {
                        let trust = match load_reseed_trust(effective_certs.as_deref()) {
                            Ok(trust) => trust,
                            Err(error) => {
                                node.shutdown();
                                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                return ExitCode::FAILURE;
                            }
                        };
                        let imported = if reseed_source.starts_with("https://") {
                            node.import_reseed_url(
                                &reseed_source,
                                &trust,
                                &ghosts_i2p_netdb::reseed::ReseedLimits::default(),
                                &reseed_policy,
                                config.reseed_proxy.as_deref(),
                            )
                            .map(|_| ())
                        } else {
                            let metadata = match std::fs::metadata(&reseed_source) {
                                Ok(metadata) if metadata.len() <= 129 * 1024 * 1024 => metadata,
                                _ => {
                                    node.shutdown();
                                    let _ = writeln!(
                                        io::stderr().lock(),
                                        "ghosts-i2p: unusable reseed SU3 file"
                                    );
                                    return ExitCode::FAILURE;
                                }
                            };
                            let _ = metadata;
                            match std::fs::read(&reseed_source) {
                                Ok(bytes) => node
                                    .import_su3(
                                        &bytes,
                                        &trust,
                                        &ghosts_i2p_netdb::reseed::ReseedLimits::default(),
                                    )
                                    .map(|_| ()),
                                Err(_) => {
                                    node.shutdown();
                                    let _ = writeln!(
                                        io::stderr().lock(),
                                        "ghosts-i2p: cannot read reseed SU3 file"
                                    );
                                    return ExitCode::FAILURE;
                                }
                            }
                        };
                        if let Err(error) = imported {
                            node.shutdown();
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                        if let Err(error) = node.connect_known_peers(dial_peers) {
                            node.shutdown();
                            let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                            return ExitCode::FAILURE;
                        }
                    } else if let Some(zip_path) = config.reseed_zipfile.clone() {
                        let loaded = (|| -> Result<usize, ghosts_i2p::live::LiveError> {
                            let metadata = std::fs::metadata(&zip_path)
                                .map_err(|_| ghosts_i2p::live::LiveError::Config)?;
                            if metadata.len() > 129 * 1024 * 1024 {
                                return Err(ghosts_i2p::live::LiveError::Oversized);
                            }
                            let bytes = std::fs::read(&zip_path)
                                .map_err(|_| ghosts_i2p::live::LiveError::Config)?;
                            node.import_zip(
                                &bytes,
                                &ghosts_i2p_netdb::reseed::ReseedLimits::default(),
                            )
                        })();
                        match loaded {
                            Ok(_) => {
                                if let Err(error) = node.connect_known_peers(dial_peers) {
                                    node.shutdown();
                                    let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                    return ExitCode::FAILURE;
                                }
                            }
                            Err(error) => {
                                node.shutdown();
                                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                return ExitCode::FAILURE;
                            }
                        }
                    } else if !config.reseed_urls.is_empty() {
                        let trust = match load_reseed_trust(effective_certs.as_deref()) {
                            Ok(trust) => trust,
                            Err(error) => {
                                node.shutdown();
                                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                return ExitCode::FAILURE;
                            }
                        };
                        let mut imported = false;
                        for url in &config.reseed_urls {
                            let target = reseed_mirror_su3_url(url);
                            match node.import_reseed_url(
                                &target,
                                &trust,
                                &ghosts_i2p_netdb::reseed::ReseedLimits::default(),
                                &reseed_policy,
                                config.reseed_proxy.as_deref(),
                            ) {
                                Ok(count) => {
                                    node.log_event(
                                        "info",
                                        "reseed",
                                        format!("imported {count} routers from {target}"),
                                    );
                                    imported = true;
                                    break;
                                }
                                Err(error) => node.log_event(
                                    "debug",
                                    "reseed",
                                    format!("reseed mirror {target} failed: {error:?}"),
                                ),
                            }
                        }
                        if !imported && config.meshnets_yggdrasil {
                            for url in &config.reseed_ygg_urls {
                                let target = reseed_mirror_su3_url(url);
                                match node.import_yggdrasil_reseed_url(
                                    &target,
                                    &trust,
                                    &ghosts_i2p_netdb::reseed::ReseedLimits::default(),
                                    &reseed_policy,
                                ) {
                                    Ok(count) => {
                                        node.log_event(
                                            "info",
                                            "reseed",
                                            format!(
                                                "imported {count} routers from Yggdrasil {target}"
                                            ),
                                        );
                                        imported = true;
                                        break;
                                    }
                                    Err(error) => node.log_event(
                                        "debug",
                                        "reseed",
                                        format!(
                                            "Yggdrasil reseed mirror {target} failed: {error:?}"
                                        ),
                                    ),
                                }
                            }
                        }
                        if imported {
                            if let Err(error) = node.connect_known_peers(dial_peers) {
                                node.shutdown();
                                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                return ExitCode::FAILURE;
                            }
                        } else {
                            node.log_event(
                                "warn",
                                "reseed",
                                "all configured reseed URLs failed; continuing with local database",
                            );
                        }
                    } else if config.meshnets_yggdrasil && !config.reseed_ygg_urls.is_empty() {
                        let trust = match load_reseed_trust(effective_certs.as_deref()) {
                            Ok(trust) => trust,
                            Err(error) => {
                                node.shutdown();
                                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                return ExitCode::FAILURE;
                            }
                        };
                        let mut imported = false;
                        for url in &config.reseed_ygg_urls {
                            let target = reseed_mirror_su3_url(url);
                            if node
                                .import_yggdrasil_reseed_url(
                                    &target,
                                    &trust,
                                    &ghosts_i2p_netdb::reseed::ReseedLimits::default(),
                                    &reseed_policy,
                                )
                                .is_ok()
                            {
                                imported = true;
                                break;
                            }
                        }
                        if imported {
                            if let Err(error) = node.connect_known_peers(dial_peers) {
                                node.shutdown();
                                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                                return ExitCode::FAILURE;
                            }
                        } else {
                            let _ = writeln!(
                                io::stderr().lock(),
                                "ghosts-i2p: all configured Yggdrasil reseed URLs failed; continuing with local database"
                            );
                        }
                    } else if dial_peers > 0 {
                        let _ = node.connect_known_peers(dial_peers);
                    }
                } else if dial_peers > 0 {
                    let _ = node.connect_known_peers(dial_peers);
                }
                let socket_base = match ghosts_i2p_client::paths::control_socket_base() {
                    Ok(base) => base,
                    Err(_) => {
                        node.shutdown();
                        let _ = writeln!(
                            io::stderr().lock(),
                            "ghosts-i2p: XDG_RUNTIME_DIR or GHOSTS_I2P_CONTROL_SOCKET required"
                        );
                        return ExitCode::FAILURE;
                    }
                };
                let listener = match bind_control_socket(&socket_base) {
                    Ok(listener) => listener,
                    Err(error) => {
                        node.shutdown();
                        let _ = writeln!(
                            io::stderr().lock(),
                            "ghosts-i2p: cannot bind control socket under {}: {error}",
                            socket_base.display()
                        );
                        return ExitCode::FAILURE;
                    }
                };
                if let Err(error) = node.attach_control_socket(listener) {
                    remove_control_socket(&socket_base);
                    node.shutdown();
                    let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                    return ExitCode::FAILURE;
                }
                let result = node.serve_until_shutdown(Duration::from_secs(2));
                let restart = node.restart_requested();
                remove_control_socket(&socket_base);
                node.shutdown();
                match result {
                    Ok(()) if restart => {
                        let _ = io::stdout().lock().write_all(b"Live daemon restarting.\n");
                        return ExitCode::from(RESTART_EXIT_CODE);
                    }
                    Ok(()) => "Live daemon stopped.\n".to_owned(),
                    Err(error) => {
                        let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {error}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (
                    init, path, listen, advertise, config, socks, http, sam, i2cp,
                );
                let _ = writeln!(
                    io::stderr().lock(),
                    "ghosts-i2p: live daemon requires Linux"
                );
                return ExitCode::FAILURE;
            }
        }
        Command::Offline(action, path) => match offline(action, &path) {
            Ok(message) => message,
            Err(message) => {
                let _ = writeln!(io::stderr().lock(), "ghosts-i2p: {message}");
                return ExitCode::FAILURE;
            }
        },
    };

    match io::stdout().lock().write_all(output.as_bytes()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Command, DEFAULT_DIAL_PEERS, LiveServices, PidFile, apply_process_limits,
        bounded_process_limit, default_live_command, default_router_port,
        load_parsed_tunnel_configuration, load_tunnel_configuration, parse_command,
        pick_interface_address, reseed_fetch_policy, reseed_mirror_su3_url,
    };
    use std::ffi::OsString;

    fn parse(args: &[&str]) -> Result<Command, &'static str> {
        parse_command(args.iter().map(OsString::from))
    }

    #[test]
    fn pidfile_is_private_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "ghosts-i2p-pidfile-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let guard = PidFile::create(&path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap().trim(),
            std::process::id().to_string()
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        drop(guard);
        assert!(!path.exists());
        assert!(PidFile::create(std::env::temp_dir().as_path()).is_err());
    }

    #[test]
    fn configured_public_host_derivation_respects_nat_and_stan() {
        use ghosts_i2p_core::config::{ParseLimits, RouterConfig};
        let config = RouterConfig::load(
            "host=8.8.8.8\naddress4=127.0.0.1\nnat=false\nstan=true",
            &[],
            ParseLimits::default(),
        )
        .unwrap();
        let configured_public = config.host.or_else(|| {
            if config.nat {
                None
            } else if config.ipv4 {
                config.address4.map(std::net::IpAddr::V4)
            } else {
                config.address6.map(std::net::IpAddr::V6)
            }
        });
        assert_eq!(
            configured_public,
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)))
        );
        let fallback = RouterConfig::load(
            "address4=203.0.113.9\nnat=false",
            &[],
            ParseLimits::default(),
        )
        .unwrap();
        assert_eq!(
            fallback.address4.map(std::net::IpAddr::V4),
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                203, 0, 113, 9
            )))
        );
    }

    #[test]
    fn process_limit_requests_respect_existing_hard_limits() {
        use ghosts_i2p_core::config::{ParseLimits, RouterConfig};
        assert_eq!(bounded_process_limit(1024, 2048), Ok(1024));
        assert_eq!(bounded_process_limit(2048, 2048), Ok(2048));
        assert!(bounded_process_limit(2049, 2048).is_err());
        let zero = RouterConfig::load("", &[], ParseLimits::default()).unwrap();
        assert!(apply_process_limits(&zero).is_ok());
    }

    #[test]
    fn tunnel_config_file_and_directory_are_combined_deterministically() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!(
            "ghosts-i2p-tunnels-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let dir = base.join("tunnels.d");
        std::fs::create_dir(&dir).unwrap();
        let file = base.join("tunnels.conf");
        std::fs::write(
            &file,
            "[one]\ntype=client\nport=16668\ndestination=one.i2p\ndestinationport=80",
        )
        .unwrap();
        std::fs::write(
            dir.join("02.conf"),
            "[three]\ntype=client\nport=16670\ndestination=three.i2p\ndestinationport=80",
        )
        .unwrap();
        std::fs::write(
            dir.join("01.conf"),
            "[two]\ntype=client\nport=16669\ndestination=two.i2p\ndestinationport=80",
        )
        .unwrap();
        std::fs::write(dir.join("ignored.txt"), "not tunnel config").unwrap();
        let specs = load_tunnel_configuration(Some(&file), Some(&dir)).unwrap();
        assert_eq!(
            specs
                .iter()
                .map(|spec| spec.name.as_str())
                .collect::<Vec<_>>(),
            ["one", "three", "two"]
        );
        std::fs::write(
            dir.join("03.conf"),
            "[one]\ntype=client\nport=16671\ndestination=duplicate.i2p\ndestinationport=80",
        )
        .unwrap();
        assert!(load_tunnel_configuration(Some(&file), Some(&dir)).is_err());
        assert!(load_tunnel_configuration(Some(&dir), None).is_err());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn torrent_tunnel_config_is_loaded_by_live_tunnel_loader() {
        let base = std::env::temp_dir().join(format!(
            "ghosts-i2p-torrent-tunnel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&base).unwrap();
        let file = base.join("tunnels.conf");
        std::fs::write(
            &file,
            "[Torrents]\ntype=torrents\ntorrentsdir=/tmp/ghosts-i2p-torrents\nrpcport=7070\nrpcpath=torrents\n",
        )
        .unwrap();
        let parsed = load_parsed_tunnel_configuration(Some(&file), None).unwrap();
        assert!(parsed.tcp.is_empty());
        assert_eq!(parsed.torrents.len(), 1);
        assert_eq!(parsed.torrents[0].torrents_dir, "/tmp/ghosts-i2p-torrents");
        assert_eq!(parsed.torrents[0].rpc_port, 7070);
        assert_eq!(parsed.torrents[0].rpc_path, "torrents");
        // Legacy TCP-only loader remains fail-closed for torrents sections.
        assert!(load_tunnel_configuration(Some(&file), None).is_err());
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn interface_address_selection_respects_name_and_family() {
        let entries = vec![
            ("lo".to_owned(), "127.0.0.1".parse().unwrap()),
            ("lo".to_owned(), "::1".parse().unwrap()),
            ("eth0".to_owned(), "192.0.2.5".parse().unwrap()),
            ("eth0".to_owned(), "2001:db8::5".parse().unwrap()),
        ];
        assert_eq!(
            pick_interface_address(&entries, "eth0", false),
            Some("192.0.2.5".parse().unwrap())
        );
        assert_eq!(
            pick_interface_address(&entries, "eth0", true),
            Some("2001:db8::5".parse().unwrap())
        );
        assert_eq!(pick_interface_address(&entries, "missing", false), None);
    }

    #[test]
    fn reseed_follow_redirect_policy_is_explicit() {
        let strict = reseed_fetch_policy(false);
        assert_eq!(strict.max_redirects, 0);
        assert!(!strict.allow_cross_host_redirects);
        let follow = reseed_fetch_policy(true);
        assert_eq!(follow.max_redirects, 3);
        assert!(follow.allow_cross_host_redirects);
    }

    #[test]
    fn reseed_mirror_urls_append_default_su3_name() {
        assert_eq!(
            reseed_mirror_su3_url("https://reseed2.i2p.net/"),
            "https://reseed2.i2p.net/i2pseeds.su3"
        );
        assert_eq!(
            reseed_mirror_su3_url("https://furland.horoshij.space/reseed/"),
            "https://furland.horoshij.space/reseed/i2pseeds.su3"
        );
        assert_eq!(
            reseed_mirror_su3_url("https://example.org/custom.su3"),
            "https://example.org/custom.su3"
        );
        assert_eq!(
            reseed_mirror_su3_url("http://[324:71e:281a:9ed3::ace]:7070/"),
            "http://[324:71e:281a:9ed3::ace]:7070/i2pseeds.su3"
        );
    }

    #[test]
    fn default_router_port_uses_host_port_and_respects_explicit_port() {
        assert_eq!(
            default_router_port(0, None),
            ghosts_i2p_core::config::DEFAULT_ROUTER_PORT
        );
        assert_eq!(default_router_port(0, Some(45_678)), 45_678);
        assert_eq!(default_router_port(44_444, Some(45_678)), 44_444);
    }

    #[test]
    fn defaults_to_honest_status() {
        assert_eq!(parse(&[]), Ok(default_live_command()));
    }

    #[test]
    fn accepts_documented_commands() {
        for flag in ["--help", "-h"] {
            assert_eq!(parse(&[flag]), Ok(Command::Help));
        }
        for flag in ["--version", "-V"] {
            assert_eq!(parse(&[flag]), Ok(Command::Version));
        }
        assert_eq!(parse(&["--status"]), Ok(Command::Status));
        assert_eq!(parse(&["--stop"]), Ok(Command::Stop));
        assert_eq!(parse(&["--restart"]), Ok(Command::Restart));
        let install = parse(&[
            "--install-user",
            "--listen",
            "127.0.0.1:51777",
            "--advertise",
            "8.8.8.8:51777",
            "--geoip",
            "/tmp/geo",
            "--no-enable",
        ])
        .unwrap();
        assert_eq!(
            install,
            Command::InstallUser {
                listen: "127.0.0.1:51777".parse().unwrap(),
                advertise: Some("8.8.8.8:51777".parse().unwrap()),
                geoip: Some(std::path::PathBuf::from("/tmp/geo")),
                enable: false,
            }
        );
        assert_eq!(
            parse(&["--install-user"]).unwrap(),
            Command::InstallUser {
                listen: "0.0.0.0:51777".parse().unwrap(),
                advertise: None,
                geoip: None,
                enable: true,
            }
        );
        assert!(parse(&["--install-user", "--nope"]).is_err());
        assert_eq!(
            parse(&[
                "--prepare-live",
                "/tmp/ghosts-i2p-store",
                "--config",
                "/tmp/ghosts-i2p.conf"
            ])
            .unwrap(),
            Command::PrepareLive {
                path: Some(std::path::PathBuf::from("/tmp/ghosts-i2p-store")),
                config: Some(std::path::PathBuf::from("/tmp/ghosts-i2p.conf")),
            }
        );
        assert_eq!(
            parse(&["--prepare-live", "/tmp/ghosts-i2p-store"]).unwrap(),
            Command::PrepareLive {
                path: Some(std::path::PathBuf::from("/tmp/ghosts-i2p-store")),
                config: None,
            }
        );
        assert_eq!(
            parse(&["--prepare-live"]).unwrap(),
            Command::PrepareLive {
                path: None,
                config: None,
            }
        );
        assert_eq!(
            parse(&["--prepare-live", "--config", "/tmp/ghosts-i2p.conf"]).unwrap(),
            Command::PrepareLive {
                path: None,
                config: Some(std::path::PathBuf::from("/tmp/ghosts-i2p.conf")),
            }
        );
        assert!(parse(&["--prepare-live", "relative"]).is_err());
        assert!(parse(&["--prepare-live", "/tmp/a", "--config", "relative"]).is_err());
        assert!(parse(&["--prepare-live", "/tmp/a", "--nope", "x"]).is_err());
    }

    #[test]
    fn rejects_unknown_arguments() {
        assert!(parse(&["--start"]).is_err());
    }

    #[test]
    fn rejects_extra_arguments() {
        assert!(parse(&["--status", "--start"]).is_err());
    }

    #[test]
    fn parses_live_daemon_options() {
        assert_eq!(
            parse(&[
                "--daemon-live",
                "/tmp/ghosts-i2p-test",
                "--listen",
                "127.0.0.1:0",
                "--advertise",
                "8.8.8.8:4567",
                "--config",
                "/tmp/ghosts-i2p.conf"
            ]),
            Ok(Command::Live {
                init: false,
                path: Some(std::path::PathBuf::from("/tmp/ghosts-i2p-test")),
                listen: Some("127.0.0.1:0".parse().unwrap()),
                advertise: Some("8.8.8.8:4567".parse().unwrap()),
                config: Some(std::path::PathBuf::from("/tmp/ghosts-i2p.conf")),
                reseed: None,
                certs: None,
                dial_peers: DEFAULT_DIAL_PEERS,
                nat_pmp: None,
                services: Box::new(LiveServices {
                    geoip: None,
                    socks: None,
                    http: None,
                    sam: None,
                    sam_udp: None,
                    i2cp: None,
                    ssu2_listen: None,
                    ssu2_advertise: None,
                    reseed_url: None,
                    clients_config: None,
                    hosts: None,
                    udp_forwarders: Vec::new(),
                    i2pcontrol_tls: None,
                    i2pcontrol_cert: None,
                    i2pcontrol_key: None,
                }),
            })
        );
        let geoip = parse(&["--daemon-live", "/tmp/a", "--geoip", "/tmp/geo"]).unwrap();
        match geoip {
            Command::Live { services, .. } => {
                assert_eq!(services.geoip, Some(std::path::PathBuf::from("/tmp/geo")));
            }
            _ => panic!("expected live command"),
        }
        assert!(
            parse(&[
                "--daemon-live",
                "/tmp/a",
                "--geoip",
                "/tmp/geo",
                "--geoip",
                "/tmp/geo2"
            ])
            .is_err()
        );
        assert!(matches!(
            parse(&["--daemon-live"]),
            Ok(Command::Live {
                path: None,
                config: None,
                ..
            })
        ));
        assert!(matches!(
            parse(&["--daemon-live", "--listen", "127.0.0.1:0"]),
            Ok(Command::Live {
                path: None,
                listen: Some(_),
                ..
            })
        ));
        assert!(parse(&["--daemon-live", "relative"]).is_err());
        assert!(parse(&["--daemon-init-live", "/tmp/a", "--listen", "bad"]).is_err());
        assert!(parse(&["--daemon-live", "/tmp/a", "--nope", "x"]).is_err());
        assert!(parse(&["--daemon-live", "/tmp/a", "--reseed", "/tmp/x"]).is_ok());
        assert!(
            parse(&[
                "--daemon-live",
                "/tmp/a",
                "--reseed",
                "/tmp/x.su3",
                "--certs",
                "/tmp/certs",
                "--dial-peers",
                "4"
            ])
            .unwrap()
            .ne(&parse(&["--daemon-live", "/tmp/a"]).unwrap())
        );
        let services = parse(&[
            "--daemon-live",
            "/tmp/a",
            "--socks",
            "127.0.0.1:4447",
            "--http",
            "127.0.0.1:4444",
            "--sam",
            "127.0.0.1:7656",
            "--sam-udp",
            "127.0.0.1:7655",
            "--i2cp",
            "127.0.0.1:7654",
        ])
        .unwrap();
        match services {
            Command::Live { services, .. } => {
                assert_eq!(services.socks, Some("127.0.0.1:4447".parse().unwrap()));
                assert_eq!(services.http, Some("127.0.0.1:4444".parse().unwrap()));
                assert_eq!(services.sam, Some("127.0.0.1:7656".parse().unwrap()));
                assert_eq!(services.sam_udp, Some("127.0.0.1:7655".parse().unwrap()));
                assert_eq!(services.i2cp, Some("127.0.0.1:7654".parse().unwrap()));
            }
            _ => panic!("expected live command"),
        }
        assert!(parse(&["--daemon-live", "/tmp/a", "--socks", "bad"]).is_err());
        assert!(
            parse(&[
                "--daemon-live",
                "/tmp/a",
                "--socks",
                "127.0.0.1:1",
                "--socks",
                "127.0.0.1:2"
            ])
            .is_err()
        );
        let ssu2 = parse(&[
            "--daemon-live",
            "/tmp/a",
            "--ssu2-listen",
            "0.0.0.0:4568",
            "--ssu2-advertise",
            "8.8.8.8:4568",
        ])
        .unwrap();
        match ssu2 {
            Command::Live { services, .. } => {
                assert_eq!(services.ssu2_listen, Some("0.0.0.0:4568".parse().unwrap()));
                assert_eq!(
                    services.ssu2_advertise,
                    Some("8.8.8.8:4568".parse().unwrap())
                );
            }
            _ => panic!("expected live command"),
        }
        assert!(
            parse(&[
                "--daemon-live",
                "/tmp/a",
                "--ssu2-advertise",
                "8.8.8.8:4568"
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "--daemon-live",
                "/tmp/a",
                "--reseed-url",
                "http://example.org/x.su3",
                "--certs",
                "/tmp/certs"
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "--daemon-live",
                "/tmp/a",
                "--reseed-url",
                "https://example.org/x.su3"
            ])
            .is_ok()
        );
        assert!(
            parse(&[
                "--daemon-live",
                "/tmp/a",
                "--reseed-url",
                "https://example.org/x.su3",
                "--reseed",
                "/tmp/x.su3",
                "--certs",
                "/tmp/certs"
            ])
            .is_err()
        );
        let reseed_url = parse(&[
            "--daemon-live",
            "/tmp/a",
            "--reseed-url",
            "https://example.org/i2pseeds.su3",
            "--certs",
            "/tmp/certs",
        ])
        .unwrap();
        match reseed_url {
            Command::Live { services, .. } => {
                assert_eq!(
                    services.reseed_url.as_deref(),
                    Some("https://example.org/i2pseeds.su3")
                );
            }
            _ => panic!("expected live command"),
        }
        let forwarders = parse(&[
            "--daemon-live",
            "/tmp/a",
            "--clients-config",
            "/tmp/tunnels.conf",
            "--hosts",
            "/tmp/hosts.txt",
            "--udp-forwarder",
            "127.0.0.1:5353,bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb,53",
        ])
        .unwrap();
        match forwarders {
            Command::Live { services, .. } => {
                assert_eq!(
                    services.clients_config,
                    Some(std::path::PathBuf::from("/tmp/tunnels.conf"))
                );
                assert_eq!(
                    services.hosts,
                    Some(std::path::PathBuf::from("/tmp/hosts.txt"))
                );
                assert_eq!(services.udp_forwarders.len(), 1);
                assert_eq!(services.udp_forwarders[0].port, 53);
            }
            _ => panic!("expected live command"),
        }
        assert!(parse(&["--daemon-live", "/tmp/a", "--udp-forwarder", "bad,host,53"]).is_err());
        assert!(
            parse(&[
                "--daemon-live",
                "/tmp/a",
                "--udp-forwarder",
                "127.0.0.1:5353,host,0"
            ])
            .is_err()
        );
        assert!(
            parse(&[
                "--daemon-live",
                "/tmp/a",
                "--i2pcontrol-tls",
                "127.0.0.1:7650"
            ])
            .is_err()
        );
        let tls_control = parse(&[
            "--daemon-live",
            "/tmp/a",
            "--i2pcontrol-tls",
            "127.0.0.1:7650",
            "--i2pcontrol-cert",
            "/tmp/control.crt",
            "--i2pcontrol-key",
            "/tmp/control.key",
        ])
        .unwrap();
        match tls_control {
            Command::Live { services, .. } => {
                assert_eq!(
                    services.i2pcontrol_tls,
                    Some("127.0.0.1:7650".parse().unwrap())
                );
                assert_eq!(
                    services.i2pcontrol_cert,
                    Some(std::path::PathBuf::from("/tmp/control.crt"))
                );
                assert_eq!(
                    services.i2pcontrol_key,
                    Some(std::path::PathBuf::from("/tmp/control.key"))
                );
            }
            _ => panic!("expected live command"),
        }
    }
}
