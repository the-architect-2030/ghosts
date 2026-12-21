use super::StorageError;
use std::fmt;

/// A lexical archive/import path, not an authorization to traverse symlinks.
/// UTF-8, slash-separated, no normalization/expansion. Maximum 32 components,
/// 255 bytes/component, 4096 bytes total. Portable Windows escapes are rejected
/// even on Linux. Actual record I/O deliberately uses single-component keys.
#[derive(Clone, PartialEq, Eq)]
pub struct RelativePath(String);
impl RelativePath {
    pub fn new(value: &str) -> Result<Self, StorageError> {
        if value.is_empty()
            || value.len() > 4096
            || value.contains(['\\', ':', '<', '>', '"', '|', '?', '*'])
            || value.chars().any(char::is_control)
        {
            return Err(StorageError::InvalidPath);
        }
        let mut components = 0;
        for part in value.split('/') {
            components += 1;
            let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
            let dos_reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
                || ["COM", "LPT"].iter().any(|prefix| {
                    stem.strip_prefix(prefix).is_some_and(|suffix| {
                        suffix.len() == 1 && matches!(suffix.as_bytes()[0], b'1'..=b'9')
                    })
                });
            if part.is_empty()
                || part.len() > 255
                || matches!(part, "." | "..")
                || part.ends_with(['.', ' '])
                || dos_reserved
                || components > 32
            {
                return Err(StorageError::InvalidPath);
            }
        }
        Ok(Self(value.to_owned()))
    }
    /// Validated relative spelling; joining alone does not protect against links.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for RelativePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RelativePath { value: <redacted> }")
    }
}

/// A flat record filename, with reserved storage-control names inaccessible.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordKey(RelativePath);
impl RecordKey {
    pub fn new(value: &str) -> Result<Self, StorageError> {
        let path = RelativePath::new(value)?;
        if value.contains('/') || value.starts_with(".ghosts-i2p-") {
            return Err(StorageError::InvalidPath);
        }
        Ok(Self(path))
    }
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}
impl fmt::Debug for RecordKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecordKey { value: <redacted> }")
    }
}
