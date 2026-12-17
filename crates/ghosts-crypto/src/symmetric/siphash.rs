//! SipHash-2-4 with 64- and 128-bit output, matching i2pd's `Siphash.h`.

use core::hash::Hasher as _;
use siphasher::sip::SipHasher24;
use siphasher::sip128::{Hasher128 as _, SipHasher24 as SipHasher24x128};

/// SipHash key length in bytes.
pub const SIPHASH_KEY_LEN: usize = 16;

/// SipHash-2-4 with 64-bit output.
#[must_use]
pub fn siphash24(key: &[u8; SIPHASH_KEY_LEN], data: &[u8]) -> u64 {
    let (k0, k1) = split_key(key);
    let mut hasher = SipHasher24::new_with_keys(k0, k1);
    hasher.write(data);
    hasher.finish()
}

/// SipHash-2-4 with 64-bit output, serialized little-endian as i2pd emits it.
#[must_use]
pub fn siphash24_bytes(key: &[u8; SIPHASH_KEY_LEN], data: &[u8]) -> [u8; 8] {
    siphash24(key, data).to_le_bytes()
}

/// SipHash-2-4 with 128-bit output, serialized little-endian (`h1` then `h2`).
#[must_use]
pub fn siphash24_128(key: &[u8; SIPHASH_KEY_LEN], data: &[u8]) -> [u8; 16] {
    let (k0, k1) = split_key(key);
    let mut hasher = SipHasher24x128::new_with_keys(k0, k1);
    hasher.write(data);
    let hash = hasher.finish128();
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&hash.h1.to_le_bytes());
    out[8..].copy_from_slice(&hash.h2.to_le_bytes());
    out
}

fn split_key(key: &[u8; SIPHASH_KEY_LEN]) -> (u64, u64) {
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    lo.copy_from_slice(&key[..8]);
    hi.copy_from_slice(&key[8..]);
    (u64::from_le_bytes(lo), u64::from_le_bytes(hi))
}
