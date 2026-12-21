//! HKDF-SHA-256.

use core::fmt;

use hkdf::Hkdf;
use sha2::Sha256;

/// Maximum HKDF-SHA-256 output length (`255 * 32`) in bytes.
pub const HKDF_SHA256_MAX_OUTPUT: usize = 255 * 32;

/// Failure of an HKDF-SHA-256 operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfError {
    /// The requested output exceeds [`HKDF_SHA256_MAX_OUTPUT`].
    OutputTooLong {
        /// The rejected output length in bytes.
        requested: usize,
    },
    /// A pseudo-random key was not exactly 32 bytes long.
    InvalidPrkLength,
}

impl fmt::Display for KdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputTooLong { requested } => write!(
                f,
                "hkdf-sha256 output of {requested} bytes exceeds the {HKDF_SHA256_MAX_OUTPUT}-byte limit"
            ),
            Self::InvalidPrkLength => {
                f.write_str("hkdf-sha256 pseudo-random key must be exactly 32 bytes")
            }
        }
    }
}

impl std::error::Error for KdfError {}

/// HKDF-SHA-256 extract step: `PRK = HMAC-SHA256(salt, ikm)`.
#[must_use]
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _hkdf) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

/// HKDF-SHA-256 expand step from an existing 32-byte PRK.
pub fn hkdf_sha256_expand(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
    if out.len() > HKDF_SHA256_MAX_OUTPUT {
        return Err(KdfError::OutputTooLong {
            requested: out.len(),
        });
    }
    let hkdf = Hkdf::<Sha256>::from_prk(prk).map_err(|_| KdfError::InvalidPrkLength)?;
    hkdf.expand(info, out).map_err(|_| KdfError::OutputTooLong {
        requested: out.len(),
    })
}

/// Full HKDF-SHA-256 extract-and-expand.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
    if out.len() > HKDF_SHA256_MAX_OUTPUT {
        return Err(KdfError::OutputTooLong {
            requested: out.len(),
        });
    }
    let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
    hkdf.expand(info, out).map_err(|_| KdfError::OutputTooLong {
        requested: out.len(),
    })
}

/// Noise `HKDF(ck, ikm)` with empty info, used for key/chaining-key evolution.
pub fn hkdf_sha256_noise(ck: &[u8; 32], ikm: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
    hkdf_sha256(ck, ikm, &[], out)
}
