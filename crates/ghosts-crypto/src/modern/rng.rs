//! OS certificate-quality randomness with no fallback.
//!
//! Entropy comes only from the operating system through `getrandom`. A failure is
//! returned to the caller and is **never** silently replaced with weaker entropy.

use core::fmt;

/// The operating-system entropy source failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntropyError;

impl fmt::Display for EntropyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("operating-system entropy source failed")
    }
}

impl std::error::Error for EntropyError {}

/// Fills `dest` with OS randomness.
pub fn fill_random(dest: &mut [u8]) -> Result<(), EntropyError> {
    getrandom::getrandom(dest).map_err(|_| EntropyError)
}

/// Returns `N` bytes of OS randomness.
pub fn random_array<const N: usize>() -> Result<[u8; N], EntropyError> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}

/// A handle to the OS entropy source.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRandom;

impl OsRandom {
    /// Creates a handle.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Fills `dest` with OS randomness.
    pub fn fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        fill_random(dest)
    }

    /// Returns `N` bytes of OS randomness.
    pub fn array<const N: usize>(&self) -> Result<[u8; N], EntropyError> {
        random_array()
    }
}
