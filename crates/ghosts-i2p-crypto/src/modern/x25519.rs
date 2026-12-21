//! X25519 key agreement (RFC 7748).
//!
//! Wraps `x25519-dalek`. Secret scalars clamp inside the library as the RFC
//! requires; the shared secret is rejected when it is the all-zero value produced
//! by low-order or invalid public inputs.

use core::fmt;

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroize;

use super::rng::{EntropyError, fill_random};

/// X25519 key length in bytes.
pub const X25519_KEY_LEN: usize = 32;

/// A long-term or ephemeral X25519 private key.
pub struct X25519Private(StaticSecret);

/// An X25519 public key (a Montgomery u-coordinate).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct X25519Public([u8; X25519_KEY_LEN]);

/// An X25519 shared secret. Wiped on drop and never debug-printed.
pub struct X25519SharedSecret([u8; X25519_KEY_LEN]);

impl X25519Private {
    /// Generates a key from OS entropy.
    pub fn generate() -> Result<Self, EntropyError> {
        let mut seed = [0u8; X25519_KEY_LEN];
        fill_random(&mut seed)?;
        let secret = StaticSecret::from(seed);
        seed.zeroize();
        Ok(Self(secret))
    }

    /// Creates a key from raw bytes (clamped during agreement).
    #[must_use]
    pub fn from_bytes(bytes: &[u8; X25519_KEY_LEN]) -> Self {
        Self(StaticSecret::from(*bytes))
    }

    /// Returns the raw private-key bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; X25519_KEY_LEN] {
        self.0.to_bytes()
    }

    /// Derives the matching public key.
    #[must_use]
    pub fn public_key(&self) -> X25519Public {
        X25519Public(PublicKey::from(&self.0).to_bytes())
    }

    /// Performs X25519 agreement, returning `None` for a low-order/invalid peer.
    #[must_use]
    pub fn diffie_hellman(&self, peer: &X25519Public) -> Option<X25519SharedSecret> {
        let shared = self.0.diffie_hellman(&PublicKey::from(peer.0));
        let bytes = shared.to_bytes();
        if bytes.iter().all(|&byte| byte == 0) {
            return None;
        }
        Some(X25519SharedSecret(bytes))
    }
}

impl core::fmt::Debug for X25519Private {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519Private(..)")
    }
}

impl X25519Public {
    /// Wraps raw public-key bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; X25519_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the raw public-key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for X25519Public {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("X25519Public").field(&self.0).finish()
    }
}

impl X25519SharedSecret {
    /// Returns the raw shared-secret bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; X25519_KEY_LEN] {
        &self.0
    }
}

impl fmt::Debug for X25519SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("X25519SharedSecret(..)")
    }
}

impl Drop for X25519SharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
