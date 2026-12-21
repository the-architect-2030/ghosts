//! SHA-1, SHA-256 and SHA-512 adapters.

use sha2::{Digest, Sha256, Sha512};

/// Length of a SHA-1 digest in bytes.
pub const SHA1_LEN: usize = 20;
/// Length of a SHA-256 digest in bytes.
pub const SHA256_LEN: usize = 32;
/// Length of a SHA-512 digest in bytes.
pub const SHA512_LEN: usize = 64;

/// SHA-1 digest of `data`.
///
/// SHA-1 is retained only for protocol-mandated legacy compatibility. It is not
/// collision resistant and must not protect new data or new identities.
#[must_use]
pub fn sha1(data: &[u8]) -> [u8; SHA1_LEN] {
    use sha1::{Digest as _, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(data);
    copy(&hasher.finalize())
}

/// SHA-256 digest of `data`; I2P's primary hash and the Noise hash.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; SHA256_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    copy(&hasher.finalize())
}

/// SHA-256 of the concatenation of `parts` without an intermediate buffer.
#[must_use]
pub fn sha256_parts(parts: &[&[u8]]) -> [u8; SHA256_LEN] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    copy(&hasher.finalize())
}

/// SHA-512 digest of `data`, used for prehashed Ed25519 and key expansion.
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; SHA512_LEN] {
    let mut hasher = Sha512::new();
    hasher.update(data);
    copy(&hasher.finalize())
}

/// Streaming SHA-256 hasher for inputs that arrive in pieces.
#[derive(Clone)]
pub struct Sha256Hasher(Sha256);

impl Sha256Hasher {
    /// Creates an empty hasher.
    #[must_use]
    pub fn new() -> Self {
        Self(Sha256::new())
    }

    /// Absorbs `data`.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Consumes the hasher and returns the digest.
    #[must_use]
    pub fn finalize(self) -> [u8; SHA256_LEN] {
        copy(&self.0.finalize())
    }
}

impl Default for Sha256Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Sha256Hasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Sha256Hasher { .. }")
    }
}

fn copy<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    out
}
