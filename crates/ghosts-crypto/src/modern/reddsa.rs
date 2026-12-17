//! RedDSA over Ed25519 as used by I2P LeaseSet2 blinding.
//!
//! Reference: pinned `libi2pd/Ed25519.cpp` (`SignRedDSA`, `CreateRedDSAPrivateKey`,
//! `BlindPublicKey`, `BlindPrivateKey`) and `Signature.h` (`RedDSA25519Signer`).
//! The group/key/signature encoding is Ed25519, but the private key is a
//! canonical scalar modulo the group order and signing derives `r` from fresh
//! 80-byte randomness instead of hashing a seed. Signing is randomized; callers
//! that need deterministic fixtures use [`RedDsaPrivate::sign_with_randomness`].
use core::fmt;

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use super::rng::random_array;

pub const REDDSA_KEY_LEN: usize = 32;
pub const REDDSA_SIGNATURE_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedDsaError {
    InvalidKey,
    InvalidSignature,
    Entropy,
}
impl fmt::Display for RedDsaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RedDSA: {self:?}")
    }
}
impl std::error::Error for RedDsaError {}

fn hash_mod_order(parts: &[&[u8]]) -> Scalar {
    let mut hasher = Sha512::new();
    for part in parts {
        hasher.update(part);
    }
    let digest: [u8; 64] = hasher.finalize().into();
    Scalar::from_bytes_mod_order_wide(&digest)
}

fn decode_point(bytes: &[u8; 32]) -> Result<curve25519_dalek::edwards::EdwardsPoint, RedDsaError> {
    let compressed = CompressedEdwardsY(*bytes);
    let point = compressed.decompress().ok_or(RedDsaError::InvalidKey)?;
    // Only canonical encodings and prime-order points are accepted.
    if point.compress().to_bytes() != *bytes || point.is_small_order() || !point.is_torsion_free() {
        return Err(RedDsaError::InvalidKey);
    }
    Ok(point)
}

/// A RedDSA private scalar (32-byte little-endian canonical scalar).
pub struct RedDsaPrivate(Scalar);

impl RedDsaPrivate {
    /// Generates a random scalar in `[0, l)` from OS entropy.
    pub fn generate() -> Result<Self, RedDsaError> {
        for _ in 0..8 {
            let bytes: [u8; 32] = random_array().map_err(|_| RedDsaError::Entropy)?;
            if let Some(scalar) = Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes)) {
                return Ok(Self(scalar));
            }
        }
        Err(RedDsaError::Entropy)
    }

    /// Imports a canonical 32-byte scalar modulo the Ed25519 group order.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, RedDsaError> {
        let scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(*bytes))
            .ok_or(RedDsaError::InvalidKey)?;
        if scalar == Scalar::ZERO {
            return Err(RedDsaError::InvalidKey);
        }
        Ok(Self(scalar))
    }

    /// Reconstructs a scalar from already-reduced arbitrary bytes (used by
    /// blinding). The caller's input is not secret beyond this point.
    pub(crate) fn from_scalar(scalar: Scalar) -> Self {
        Self(scalar)
    }

    /// Returns the canonical little-endian scalar bytes (secret).
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Derives the public key `B * a`.
    pub fn public_key(&self) -> RedDsaPublic {
        let point = ED25519_BASEPOINT_POINT * self.0;
        RedDsaPublic(point.compress().to_bytes())
    }

    /// Signs with fresh 80-byte OS randomness as in i2pd's `SignRedDSA`.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; REDDSA_SIGNATURE_LEN], RedDsaError> {
        let randomness: Zeroizing<[u8; 80]> =
            Zeroizing::new(random_array().map_err(|_| RedDsaError::Entropy)?);
        Ok(self.sign_with_randomness(message, &randomness))
    }

    /// Deterministic test/fixture entry point; `t` is the 80-byte randomizer.
    pub fn sign_with_randomness(&self, message: &[u8], t: &[u8; 80]) -> [u8; REDDSA_SIGNATURE_LEN] {
        let public = *self.public_key().as_bytes();
        let r = hash_mod_order(&[t, &public, message]);
        let r_point = (ED25519_BASEPOINT_POINT * r).compress().to_bytes();
        let h = hash_mod_order(&[&r_point, &public, message]);
        let s = r + h * self.0;
        let mut signature = [0u8; REDDSA_SIGNATURE_LEN];
        signature[..32].copy_from_slice(&r_point);
        signature[32..].copy_from_slice(&s.to_bytes());
        signature
    }
}

impl Drop for RedDsaPrivate {
    fn drop(&mut self) {
        let mut bytes = self.0.to_bytes();
        bytes.zeroize();
    }
}

impl fmt::Debug for RedDsaPrivate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedDsaPrivate(..)")
    }
}

/// A RedDSA public key (canonical compressed Edwards point).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RedDsaPublic([u8; REDDSA_KEY_LEN]);

impl RedDsaPublic {
    /// Parses a canonical prime-order compressed Edwards point.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, RedDsaError> {
        let _ = decode_point(bytes)?;
        Ok(Self(*bytes))
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; REDDSA_KEY_LEN] {
        &self.0
    }

    /// Verifies a RedDSA signature (`R || S`, 64 bytes).
    pub fn verify(&self, message: &[u8], signature: &[u8; REDDSA_SIGNATURE_LEN]) -> bool {
        let Ok(public) = decode_point(&self.0) else {
            return false;
        };
        let r_bytes: [u8; 32] = signature[..32].try_into().expect("fixed split");
        let s_bytes: [u8; 32] = signature[32..].try_into().expect("fixed split");
        let Ok(r_point) = decode_point(&r_bytes) else {
            return false;
        };
        let Some(s) = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) else {
            return false;
        };
        let h = hash_mod_order(&[&r_bytes, &self.0, message]);
        let expected = ED25519_BASEPOINT_POINT * s - h * public;
        expected == r_point
    }
}

impl fmt::Debug for RedDsaPublic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RedDsaPublic").field(&self.0).finish()
    }
}
