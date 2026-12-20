use super::{
    ConfigError, Document, ParseLimits, RouterConfig, TorrentTunnelSpec, TunnelSpec,
    parse_tunnels_config,
};
use crate::storage::StorageError;
use std::collections::BTreeSet;
use std::fmt;

pub const MAIN_CONFIG_KIND: u16 = 1;
pub const TUNNEL_CONFIG_KIND: u16 = 2;

/// No raw OS/configuration messages or input contents are included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotError {
    Config(ConfigError),
    Storage(StorageError),
    InvalidUtf8,
}
impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "configuration snapshot error: {self:?}")
    }
}
impl std::error::Error for SnapshotError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Config(error) => Some(error),
            Self::Storage(error) => Some(error),
            Self::InvalidUtf8 => None,
        }
    }
}
impl From<ConfigError> for SnapshotError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}
impl From<StorageError> for SnapshotError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

/// A fully prepared offline snapshot. Replacing the caller's old snapshot is an
/// explicit action after success; parsing never mutates it or live services.
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigurationSnapshot {
    pub router: RouterConfig,
    pub tunnels: Vec<TunnelSpec>,
    pub torrent_tunnels: Vec<TorrentTunnelSpec>,
}
impl fmt::Debug for ConfigurationSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigurationSnapshot")
            .field("tunnels", &self.tunnels.len())
            .field("torrent_tunnels", &self.torrent_tunnels.len())
            .finish_non_exhaustive()
    }
}

impl ConfigurationSnapshot {
    /// Configurations are supplied in explicit order, not discovered globally.
    /// Aggregate bytes, entries, sections and file count are bounded. Duplicated
    /// names/listeners across files are rejected rather than last-file-wins.
    pub fn prepare(
        main: &str,
        tunnel_files: &[&str],
        args: &[&str],
        limits: ParseLimits,
    ) -> Result<Self, ConfigError> {
        if tunnel_files.len() > limits.sections || args.len() > limits.entries.saturating_mul(2) {
            return Err(ConfigError::Limit);
        }
        let mut total_bytes = args.iter().try_fold(0usize, |sum, arg| {
            sum.checked_add(arg.len()).ok_or(ConfigError::Limit)
        })?;
        let mut total_entries = args.iter().filter(|arg| arg.starts_with("--")).count();
        if total_entries > limits.entries {
            return Err(ConfigError::Limit);
        }
        let mut total_sections = 0usize;
        for text in std::iter::once(main).chain(tunnel_files.iter().copied()) {
            total_bytes = total_bytes
                .checked_add(text.len())
                .ok_or(ConfigError::Limit)?;
            if total_bytes > limits.bytes {
                return Err(ConfigError::Limit);
            }
            let document = Document::parse(text, limits)?;
            total_sections = total_sections
                .checked_add(document.sections.len() - 1)
                .ok_or(ConfigError::Limit)?;
            for section in document.sections.values() {
                total_entries = total_entries
                    .checked_add(section.len())
                    .ok_or(ConfigError::Limit)?;
            }
            if total_sections > limits.sections || total_entries > limits.entries {
                return Err(ConfigError::Limit);
            }
        }
        let router = RouterConfig::load(main, args, limits)?;
        let mut tunnels = Vec::new();
        let mut torrent_tunnels: Vec<TorrentTunnelSpec> = Vec::new();
        let mut names = BTreeSet::new();
        for text in tunnel_files {
            let parsed = parse_tunnels_config(text, limits)?;
            for spec in parsed.tcp {
                if !names.insert(spec.name.clone()) {
                    return Err(ConfigError::Duplicate { location: 0 });
                }
                if tunnels
                    .iter()
                    .any(|other| super::tunnels::conflicts(other, &spec))
                {
                    return Err(ConfigError::InvalidValue);
                }
                tunnels.push(spec);
            }
            for spec in parsed.torrents {
                if !names.insert(spec.name.clone()) {
                    return Err(ConfigError::Duplicate { location: 0 });
                }
                if spec.keys != "transient"
                    && torrent_tunnels.iter().any(|other| other.keys == spec.keys)
                {
                    return Err(ConfigError::InvalidValue);
                }
                torrent_tunnels.push(spec);
            }
        }
        Ok(Self {
            router,
            tunnels,
            torrent_tunnels,
        })
    }

    /// Conservative restart plan; no tunnel/key/ACL change is applied in place.
    pub fn requires_restart(&self, replacement: &Self) -> bool {
        self.router.reload_requires_restart(&replacement.router)
            || self.tunnels != replacement.tunnels
            || self.torrent_tunnels != replacement.torrent_tunnels
    }

    /// Loads only named ghosts-format configuration records from a held private
    /// store. No automatic imports, directory scans or writes. Read/UTF8/syntax
    /// errors leave the caller's previous snapshot and on-disk records untouched.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    pub fn load_from_store(
        store: &crate::storage::DataDir,
        main: &crate::storage::RecordKey,
        tunnel_keys: &[crate::storage::RecordKey],
        args: &[&str],
        limits: ParseLimits,
    ) -> Result<Self, SnapshotError> {
        if tunnel_keys.len() > limits.sections {
            return Err(ConfigError::Limit.into());
        }
        let main = String::from_utf8(store.read_record(main, MAIN_CONFIG_KIND, limits.bytes)?)
            .map_err(|_| SnapshotError::InvalidUtf8)?;
        let mut remaining = limits
            .bytes
            .checked_sub(main.len())
            .ok_or(ConfigError::Limit)?;
        let mut files = Vec::new();
        for key in tunnel_keys {
            let text = String::from_utf8(store.read_record(key, TUNNEL_CONFIG_KIND, remaining)?)
                .map_err(|_| SnapshotError::InvalidUtf8)?;
            remaining = remaining
                .checked_sub(text.len())
                .ok_or(ConfigError::Limit)?;
            files.push(text);
        }
        let references: Vec<_> = files.iter().map(String::as_str).collect();
        Ok(Self::prepare(&main, &references, args, limits)?)
    }
}
