//! Ed25519 signatures (RFC 8032).
//!
//! Wraps `ed25519-dalek`. Two verification entry points are exposed explicitly:
//! [`Ed25519Public::verify`] follows the baseline's standard (non-strict) check,
//! while [`Ed25519Public::verify_strict`] additionally rejects small-order and
//! non-canonical encodings.
//!
//! Ed25519ph (RFC 8032 prehashed variant with empty context) is exposed
//! through [`Ed25519Private::sign_ph`], [`Ed25519Public::verify_ph`] and
//! [`Ed25519Public::verify_ph_strict`], using `ed25519-dalek`'s reviewed
//! `digest` feature. Contexts and multi-part prehash streaming are not exposed.

use core::fmt;

use ed25519_dalek::{Sha512, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::Digest;
use zeroize::Zeroize;

use super::rng::{EntropyError, fill_random};

/// Ed25519 key length in bytes.
pub const ED25519_KEY_LEN: usize = 32;
/// Ed25519 signature length in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Ed25519 input or key failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed25519Error {
    /// The public key is not a valid compressed Edwards point.
    InvalidPublicKey,
}

impl fmt::Display for Ed25519Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey => f.write_str("invalid Ed25519 public key"),
        }
    }
}

impl std::error::Error for Ed25519Error {}

/// An Ed25519 signing key.
pub struct Ed25519Private(SigningKey);

/// An Ed25519 verifying key (compressed Edwards point).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ed25519Public(VerifyingKey);

impl Ed25519Private {
    /// Generates a key from OS entropy.
    pub fn generate() -> Result<Self, EntropyError> {
        let mut seed = [0u8; ED25519_KEY_LEN];
        fill_random(&mut seed)?;
        let key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self(key))
    }

    /// Creates a key from a 32-byte seed (the RFC 8032 secret key).
    #[must_use]
    pub fn from_seed(seed: &[u8; ED25519_KEY_LEN]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// Returns the 32-byte seed.
    #[must_use]
    pub fn to_seed(&self) -> [u8; ED25519_KEY_LEN] {
        self.0.to_bytes()
    }

    /// Derives the matching public key.
    #[must_use]
    pub fn public_key(&self) -> Ed25519Public {
        Ed25519Public(self.0.verifying_key())
    }

    /// Signs `message`.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; ED25519_SIGNATURE_LEN] {
        self.0.sign(message).to_bytes()
    }

    /// Signs `message` with Ed25519ph (SHA-512 prehash, empty context).
    #[must_use]
    pub fn sign_ph(&self, message: &[u8]) -> [u8; ED25519_SIGNATURE_LEN] {
        let prehashed = Sha512::default().chain_update(message);
        self.0
            .sign_prehashed(prehashed, None)
            .expect("fixed valid Ed25519ph key")
            .to_bytes()
    }
}

impl fmt::Debug for Ed25519Private {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ed25519Private(..)")
    }
}

impl Ed25519Public {
    /// Parses a compressed Edwards point.
    ///
    /// Only encodings that fail to decompress are rejected. Small-order and
    /// non-canonical encodings are accepted here (as the baseline does) and must
    /// be rejected with [`Ed25519Public::verify_strict`] when a protocol requires
    /// it. A malformed key that decompresses to a small-order point can otherwise
    /// make some signatures verify for every message.
    pub fn from_bytes(bytes: &[u8; ED25519_KEY_LEN]) -> Result<Self, Ed25519Error> {
        VerifyingKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| Ed25519Error::InvalidPublicKey)
    }

    /// Returns the compressed public-key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> [u8; ED25519_KEY_LEN] {
        self.0.to_bytes()
    }

    /// Standard Ed25519 verification.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8; ED25519_SIGNATURE_LEN]) -> bool {
        self.0
            .verify(message, &Signature::from_bytes(signature))
            .is_ok()
    }

    /// Strict verification, additionally rejecting small-order/non-canonical keys.
    #[must_use]
    pub fn verify_strict(&self, message: &[u8], signature: &[u8; ED25519_SIGNATURE_LEN]) -> bool {
        self.0
            .verify_strict(message, &Signature::from_bytes(signature))
            .is_ok()
    }

    /// Ed25519ph verification (SHA-512 prehash, empty context).
    #[must_use]
    pub fn verify_ph(&self, message: &[u8], signature: &[u8; ED25519_SIGNATURE_LEN]) -> bool {
        let prehashed = Sha512::default().chain_update(message);
        self.0
            .verify_prehashed(prehashed, None, &Signature::from_bytes(signature))
            .is_ok()
    }

    /// Strict Ed25519ph verification.
    #[must_use]
    pub fn verify_ph_strict(
        &self,
        message: &[u8],
        signature: &[u8; ED25519_SIGNATURE_LEN],
    ) -> bool {
        let prehashed = Sha512::default().chain_update(message);
        self.0
            .verify_prehashed_strict(prehashed, None, &Signature::from_bytes(signature))
            .is_ok()
    }
}

impl fmt::Debug for Ed25519Public {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Ed25519Public")
            .field(&self.0.to_bytes())
            .finish()
    }
}
