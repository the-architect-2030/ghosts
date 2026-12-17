//! HMAC-SHA-256.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// Length of an HMAC-SHA-256 tag in bytes.
pub const HMAC_SHA256_LEN: usize = 32;

type HmacSha256 = Hmac<Sha256>;

/// Returns the HMAC-SHA-256 tag of `data` under `key` (any length).
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; HMAC_SHA256_LEN] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    finish(mac)
}

/// Returns the HMAC-SHA-256 tag over the concatenation of `parts`.
#[must_use]
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; HMAC_SHA256_LEN] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    for part in parts {
        mac.update(part);
    }
    finish(mac)
}

/// Verifies a tag in constant time.
#[must_use]
pub fn hmac_sha256_verify(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    hmac_sha256(key, data).as_slice().ct_eq(tag).into()
}

fn finish(mac: HmacSha256) -> [u8; HMAC_SHA256_LEN] {
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; HMAC_SHA256_LEN];
    out.copy_from_slice(&bytes);
    out
}
