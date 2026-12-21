//! Linux foreground daemon lifecycle: owned M20 identity, bounded Unix-socket
//! control server and explicit shutdown. No networking or automatic discovery.
use crate::{
    control::{Control, MAX_REQUEST},
    router::{Error as RouterError, Router},
};
use ghosts_i2p_core::{
    config::RouterConfig,
    storage::{DataDir, StorageError},
    time::{Clock, SystemClock},
};
use std::{
    fs::{self, Permissions},
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt},
    os::unix::net::{UnixListener, UnixStream},
    path::Path,
    time::Duration,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Router(RouterError),
    Storage(StorageError),
    Clock,
    Io(std::io::ErrorKind),
    Oversized,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "daemon: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<RouterError> for Error {
    fn from(e: RouterError) -> Self {
        Self::Router(e)
    }
}
impl From<StorageError> for Error {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}

pub struct DaemonReport {
    pub connections: usize,
    pub requests: usize,
    pub shutdown_requested: bool,
    pub restart_requested: bool,
}

pub struct Daemon {
    router: Router,
    pub control: Control,
}
impl Daemon {
    /// Resume an existing identity. Corrupt/missing/locked state never causes
    /// silent key generation.
    pub fn resume(
        dir: DataDir,
        config: &RouterConfig,
        password: Option<&str>,
    ) -> Result<Self, Error> {
        let now = SystemClock::default().wall().map_err(|_| Error::Clock)?;
        let router = Router::resume(dir, config, now)?;
        let mut control = match password {
            Some(password) => Control::new(password),
            None => Control::local(),
        };
        let snapshot = router.snapshot()?;
        let date = snapshot.published.date().map_err(|_| Error::Clock)?;
        control.set_router_info(env!("CARGO_PKG_VERSION"), "ready (offline)", 0);
        let _ = date;
        Ok(Self { router, control })
    }
    /// Explicit first boot only.
    pub fn initialize(
        parent: &Path,
        name: &str,
        config: &RouterConfig,
        password: Option<&str>,
    ) -> Result<Self, Error> {
        let now = SystemClock::default().wall().map_err(|_| Error::Clock)?;
        let dir = DataDir::create(parent, name)?;
        let router = Router::initialize(dir, config, now)?;
        let control = match password {
            Some(password) => Control::new(password),
            None => Control::local(),
        };
        Ok(Self { router, control })
    }
    pub fn identity(&self) -> ghosts_i2p_core::wire::RouterHash {
        self.router.identity()
    }
    pub fn descriptor(&self) -> Result<&[u8], RouterError> {
        self.router.descriptor()
    }
    pub fn refresh(&mut self) -> Result<bool, Error> {
        let now = SystemClock::default().wall().map_err(|_| Error::Clock)?;
        Ok(self.router.refresh(now)?)
    }
    pub fn shutdown(self) {
        self.router.shutdown();
    }

    fn handle_client(&mut self, mut stream: UnixStream) -> Result<usize, Error> {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        let mut input = Vec::new();
        Read::by_ref(&mut stream)
            .take((MAX_REQUEST + 2) as u64)
            .read_to_end(&mut input)
            .map_err(|e| Error::Io(e.kind()))?;
        if input.len() > MAX_REQUEST + 1 {
            let response = b"{\"id\":null,\"result\":null,\"error\":{\"code\":-32600,\"message\":\"Request too large\"}}\n";
            let _ = stream.write_all(response);
            return Ok(1);
        }
        let now = SystemClock::default()
            .wall()
            .map_err(|_| Error::Clock)?
            .seconds();
        let mut count = 0;
        for line in input.split(|b| *b == b'\n') {
            if line.is_empty() {
                continue;
            }
            let response = self.control.handle(line, now);
            stream
                .write_all(&response)
                .map_err(|e| Error::Io(e.kind()))?;
            stream.write_all(b"\n").map_err(|e| Error::Io(e.kind()))?;
            count += 1;
        }
        let _ = stream.flush();
        let _ = stream.shutdown(Shutdown::Both);
        Ok(count)
    }

    /// Serve connections in the foreground. Stops on control shutdown or
    /// after `max_requests` JSON-RPC requests for bounded tests.
    pub fn serve(
        mut self,
        listener: UnixListener,
        max_requests: Option<usize>,
    ) -> Result<DaemonReport, Error> {
        let mut report = DaemonReport {
            connections: 0,
            requests: 0,
            shutdown_requested: false,
            restart_requested: false,
        };
        for incoming in listener.incoming() {
            let stream = match incoming {
                Ok(stream) => stream,
                Err(e) => return Err(Error::Io(e.kind())),
            };
            report.connections += 1;
            report.requests += self.handle_client(stream)?;
            if self.control.restart_requested() {
                report.restart_requested = true;
                break;
            }
            if self.control.shutdown_requested() {
                report.shutdown_requested = true;
                break;
            }
            if max_requests.is_some_and(|max| report.requests >= max) {
                break;
            }
        }
        self.router.shutdown();
        Ok(report)
    }
}

/// Create `$XDG_RUNTIME_DIR/ghosts-i2p` (0700) and bind `control.sock` (0600).
/// Removes a stale socket left by an unclean exit (for example SIGINT/kill),
/// but refuses to replace a socket with a live listener.
pub fn bind_control_socket(base: &Path) -> Result<UnixListener, Error> {
    let dir = base.join("ghosts-i2p");
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&dir).map_err(|e| Error::Io(e.kind()))?;
    }
    fs::set_permissions(&dir, Permissions::from_mode(0o700)).map_err(|e| Error::Io(e.kind()))?;
    let socket_path = dir.join("control.sock");
    if let Ok(metadata) = fs::symlink_metadata(&socket_path) {
        if !metadata.file_type().is_socket() {
            return Err(Error::Io(io::ErrorKind::AddrInUse));
        }
        match UnixStream::connect(&socket_path) {
            Ok(_) => return Err(Error::Io(io::ErrorKind::AddrInUse)),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) =>
            {
                fs::remove_file(&socket_path).map_err(|e| Error::Io(e.kind()))?;
            }
            Err(error) => return Err(Error::Io(error.kind())),
        }
    }
    let listener = UnixListener::bind(&socket_path).map_err(|e| Error::Io(e.kind()))?;
    fs::set_permissions(&socket_path, Permissions::from_mode(0o600))
        .map_err(|e| Error::Io(e.kind()))?;
    Ok(listener)
}

/// Remove the control socket path only if it is a Unix socket we own after
/// listener shutdown.
pub fn remove_control_socket(base: &Path) {
    let dir = base.join("ghosts-i2p");
    let _ = fs::remove_file(dir.join("control.sock"));
    let _ = fs::remove_dir(&dir);
}
