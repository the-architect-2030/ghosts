//! Runtime path resolution for installed and development launches.
//!
//! Installed binaries (`/usr/bin/ghosts-i2p`, `/usr/bin/ghosts-i2p-ui`,
//! `~/.local/bin/...`, or extracted package directories) use the normal XDG
//! locations. Binaries running directly from a Cargo `target/<profile>/`
//! directory use those persistent XDG locations too when any
//! `ghosts-i2p` directory already exists under `~/.config`, `~/.local/share`
//! or `~/.local/state` (or the corresponding XDG env override). Otherwise they
//! place config, router store, UI state and the control socket under a private
//! per-user temporary directory (`$TMPDIR/ghosts-i2p-dev-<uid>`, normally
//! `/tmp/...`) so an ordinary development run does not leave persistent files
//! in the user's home and the OS clears them on reboot.
//! `GHOSTS_I2P_DEV_ROOT` selects a custom absolute development root (and forces
//! development mode); `GHOSTS_I2P_CONTROL_SOCKET` overrides the control-socket
//! base directory in either mode.
use std::{
    env, fmt, fs, io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Component, Path, PathBuf},
};

pub const DEV_ROOT_ENV: &str = "GHOSTS_I2P_DEV_ROOT";
pub const CONTROL_SOCKET_BASE_ENV: &str = "GHOSTS_I2P_CONTROL_SOCKET";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    Io(io::ErrorKind),
    Missing(&'static str),
    InvalidDevRoot,
    UnsafeDevRoot,
}
impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "runtime path I/O error: {kind:?}"),
            Self::Missing(what) => write!(f, "runtime path requires {what}"),
            Self::InvalidDevRoot => {
                write!(f, "development runtime directory must be an absolute path")
            }
            Self::UnsafeDevRoot => {
                write!(
                    f,
                    "development runtime directory must be a private owned directory"
                )
            }
        }
    }
}
impl std::error::Error for PathError {}
impl From<io::Error> for PathError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

fn env_nonempty(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// True only for a binary emitted directly into a Cargo target profile
/// (`.../target/debug/exe`, `.../target/release/exe`, or a cross target
/// `.../target/<triple>/release/exe`). Package staging, `/usr/bin`, and
/// `~/.local/bin` paths return false.
pub fn is_development_executable(exe: &Path) -> bool {
    let Some(profile_dir) = exe.parent() else {
        return false;
    };
    let Some(profile) = profile_dir.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if !matches!(profile, "debug" | "release") {
        return false;
    }
    let Some(container) = profile_dir.parent() else {
        return false;
    };
    container.file_name().and_then(|name| name.to_str()) == Some("target")
        || container
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            == Some("target")
}

fn current_uid() -> Result<u32, PathError> {
    fs::metadata("/proc/self")
        .map(|metadata| metadata.uid())
        .map_err(|error| PathError::Io(error.kind()))
}

fn clean_dev_root(path: PathBuf) -> Result<PathBuf, PathError> {
    if !path.is_absolute()
        || path.file_name().is_none()
        || path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
    {
        return Err(PathError::InvalidDevRoot);
    }
    Ok(path)
}

/// Computes the development root without creating it. Returns `None` for an
/// installed binary unless the explicit override is set.
pub fn development_root_path() -> Result<Option<PathBuf>, PathError> {
    if let Some(root) = env_nonempty(DEV_ROOT_ENV) {
        return clean_dev_root(root).map(Some);
    }
    let exe = env::current_exe().map_err(|error| PathError::Io(error.kind()))?;
    if !is_development_executable(&exe) {
        return Ok(None);
    }
    if persistent_xdg_layout_exists()? {
        return Ok(None);
    }
    let uid = current_uid()?;
    let root = env::temp_dir().join(format!("ghosts-i2p-dev-{uid}"));
    clean_dev_root(root).map(Some)
}

fn persistent_xdg_layout_exists() -> Result<bool, PathError> {
    let candidates = [
        installed_home("XDG_CONFIG_HOME", ".config")?.join("ghosts-i2p"),
        installed_home("XDG_DATA_HOME", ".local/share")?.join("ghosts-i2p"),
        installed_home("XDG_STATE_HOME", ".local/state")?.join("ghosts-i2p"),
    ];
    Ok(candidates.iter().any(|path| path.exists()))
}

fn ensure_private_directory(path: &Path) -> Result<(), PathError> {
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700).recursive(true);
    builder.create(path)?;
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != current_uid()?
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(PathError::UnsafeDevRoot);
    }
    Ok(())
}

fn prepared_development_root() -> Result<Option<PathBuf>, PathError> {
    let Some(root) = development_root_path()? else {
        return Ok(None);
    };
    ensure_private_directory(&root)?;
    Ok(Some(root))
}

fn installed_home(variable: &str, fallback: &str) -> Result<PathBuf, PathError> {
    if let Some(path) = env_nonempty(variable) {
        return Ok(path);
    }
    let home = env_nonempty("HOME").ok_or(PathError::Missing("HOME or XDG base directory"))?;
    Ok(home.join(fallback))
}

pub fn config_home() -> Result<PathBuf, PathError> {
    match prepared_development_root()? {
        Some(root) => Ok(root.join("config")),
        None => installed_home("XDG_CONFIG_HOME", ".config"),
    }
}

pub fn data_home() -> Result<PathBuf, PathError> {
    match prepared_development_root()? {
        Some(root) => Ok(root.join("data")),
        None => installed_home("XDG_DATA_HOME", ".local/share"),
    }
}

pub fn state_home() -> Result<PathBuf, PathError> {
    match prepared_development_root()? {
        Some(root) => Ok(root.join("state")),
        None => installed_home("XDG_STATE_HOME", ".local/state"),
    }
}

/// Base directory for runtime sockets: `$XDG_RUNTIME_DIR` when installed and a
/// private `run/` directory inside the temporary development root when run
/// directly from `target/`.
pub fn runtime_base() -> Result<PathBuf, PathError> {
    match prepared_development_root()? {
        Some(root) => {
            let run = root.join("run");
            ensure_private_directory(&run)?;
            Ok(run)
        }
        None => env_nonempty("XDG_RUNTIME_DIR")
            .ok_or(PathError::Missing("XDG_RUNTIME_DIR or dev runtime root")),
    }
}

/// Base directory passed to the daemon control-socket helpers. The explicit
/// environment override wins; the helpers append the `ghosts-i2p` namespace.
pub fn control_socket_base() -> Result<PathBuf, PathError> {
    if let Some(base) = env_nonempty(CONTROL_SOCKET_BASE_ENV) {
        return Ok(base);
    }
    runtime_base()
}

pub fn default_config_path() -> Result<PathBuf, PathError> {
    Ok(config_home()?.join("ghosts-i2p/ghosts-i2p.conf"))
}

pub fn default_store_path() -> Result<PathBuf, PathError> {
    Ok(data_home()?.join("ghosts-i2p/router"))
}

pub fn default_socket_path() -> Result<PathBuf, PathError> {
    Ok(control_socket_base()?.join("ghosts-i2p/control.sock"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_profile_executables_are_development_only() {
        for exe in [
            "/home/user/project/target/debug/ghosts-i2p",
            "/home/user/project/target/release/ghosts-i2p",
            "/home/user/project/target/x86_64-unknown-linux-gnu/release/ghosts-i2p",
        ] {
            assert!(is_development_executable(Path::new(exe)), "{exe}");
        }
        for exe in [
            "/usr/bin/ghosts-i2p",
            "/home/user/.local/bin/ghosts-i2p",
            "/opt/ghosts-i2p/bin/ghosts-i2p",
            "/home/user/project/target/package/root/usr/bin/ghosts-i2p",
            "/home/user/project/target/debug/deps/ghosts_i2p-1234",
            "/home/user/project/target/other/ghosts-i2p",
        ] {
            assert!(!is_development_executable(Path::new(exe)), "{exe}");
        }
    }

    #[test]
    fn dev_root_rejects_relative_or_parent_paths() {
        assert_eq!(
            clean_dev_root(PathBuf::from("relative/dev")),
            Err(PathError::InvalidDevRoot)
        );
        assert_eq!(
            clean_dev_root(PathBuf::from("/tmp/../dev")),
            Err(PathError::InvalidDevRoot)
        );
        assert_eq!(
            clean_dev_root(PathBuf::from("/tmp/ghosts-i2p-dev-1000")),
            Ok(PathBuf::from("/tmp/ghosts-i2p-dev-1000"))
        );
    }

    #[test]
    fn development_root_requires_private_owned_directory() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let suffix = format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(format!("ghosts-i2p-path-test-{suffix}"));
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o755);
        builder.create(&root).unwrap();
        assert_eq!(
            ensure_private_directory(&root),
            Err(PathError::UnsafeDevRoot)
        );
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(ensure_private_directory(&root), Ok(()));
        fs::remove_dir_all(&root).unwrap();
    }
}
