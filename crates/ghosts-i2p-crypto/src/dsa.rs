//! Legacy I2P DSA-SHA1 identity signatures (fixed 1024/160 domain parameters).
//!
//! # What this module does
//!
//! I2P's original identity format used the Digital Signature Algorithm (DSA)
//! with SHA-1. New Ghosts-I2P identities use Ed25519, but legacy routers and
//! destinations must still be parsed, verified and occasionally imported. This
//! module implements that compatibility path in pure Rust.
//!
//! # Wire format
//!
//! * Public key: 128-byte big-endian `y`, zero-padded on the left.
//! * Private key: 20-byte big-endian scalar `x` with `0 < x < q`.
//! * Signature: 40-byte raw `r || s`, each component 20 bytes big-endian.
//!
//! The fixed domain parameters match legacy I2P identities with signing key
//! type 0. Signing uses deterministic RFC 6979 nonces derived with HMAC-SHA-1,
//! so signing the same message with the same key is reproducible.
//!
//! # Security notes
//!
//! Private scalars and nonce state use zeroizing buffers. Big-integer
//! arithmetic uses `num-bigint` and is **not constant-time**, and intermediate
//! `BigUint` values are not fully wiped; this is a documented compatibility
//! residual risk. Never choose DSA-SHA1 for a new identity.
//!
//! # Example
//!
//! ```
//! use ghosts_i2p_crypto::dsa::{DsaPrivateKey, verify_sha1};
//!
//! let key = DsaPrivateKey::generate().expect("OS entropy");
//! let message = b"legacy router identity";
//! let signature = key.sign_sha1(message);
//! assert!(verify_sha1(&key.public_key().to_bytes(), message, &signature));
//! ```
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use sha1::{Digest, Sha1};
use std::sync::OnceLock;
use zeroize::Zeroizing;

/// Size in bytes of an I2P DSA public key (`y`, big-endian, zero padded).
pub const PUBLIC_KEY_LEN: usize = 128;
/// Size in bytes of an I2P DSA private scalar (`x`, big-endian).
pub const PRIVATE_KEY_LEN: usize = 20;
/// Size in bytes of a raw DSA signature (`r || s`, 20 bytes each).
pub const SIGNATURE_LEN: usize = 40;

const P_BYTES: [u8; 128] = [
    0x9c, 0x05, 0xb2, 0xaa, 0x96, 0x0d, 0x9b, 0x97, 0xb8, 0x93, 0x19, 0x63, 0xc9, 0xcc, 0x9e, 0x8c,
    0x30, 0x26, 0xe9, 0xb8, 0xed, 0x92, 0xfa, 0xd0, 0xa6, 0x9c, 0xc8, 0x86, 0xd5, 0xbf, 0x80, 0x15,
    0xfc, 0xad, 0xae, 0x31, 0xa0, 0xad, 0x18, 0xfa, 0xb3, 0xf0, 0x1b, 0x00, 0xa3, 0x58, 0xde, 0x23,
    0x76, 0x55, 0xc4, 0x96, 0x4a, 0xfa, 0xa2, 0xb3, 0x37, 0xe9, 0x6a, 0xd3, 0x16, 0xb9, 0xfb, 0x1c,
    0xc5, 0x64, 0xb5, 0xae, 0xc5, 0xb6, 0x9a, 0x9f, 0xf6, 0xc3, 0xe4, 0x54, 0x87, 0x07, 0xfe, 0xf8,
    0x50, 0x3d, 0x91, 0xdd, 0x86, 0x02, 0xe8, 0x67, 0xe6, 0xd3, 0x5d, 0x22, 0x35, 0xc1, 0x86, 0x9c,
    0xe2, 0x47, 0x9c, 0x3b, 0x9d, 0x54, 0x01, 0xde, 0x04, 0xe0, 0x72, 0x7f, 0xb3, 0x3d, 0x65, 0x11,
    0x28, 0x5d, 0x4c, 0xf2, 0x95, 0x38, 0xd9, 0xe3, 0xb6, 0x05, 0x1f, 0x5b, 0x22, 0xcc, 0x1c, 0x93,
];
const Q_BYTES: [u8; 20] = [
    0xa5, 0xdf, 0xc2, 0x8f, 0xef, 0x4c, 0xa1, 0xe2, 0x86, 0x74, 0x4c, 0xd8, 0xee, 0xd9, 0xd2, 0x9d,
    0x68, 0x40, 0x46, 0xb7,
];
const G_BYTES: [u8; 128] = [
    0x0c, 0x1f, 0x4d, 0x27, 0xd4, 0x00, 0x93, 0xb4, 0x29, 0xe9, 0x62, 0xd7, 0x22, 0x38, 0x24, 0xe0,
    0xbb, 0xc4, 0x7e, 0x7c, 0x83, 0x2a, 0x39, 0x23, 0x6f, 0xc6, 0x83, 0xaf, 0x84, 0x88, 0x95, 0x81,
    0x07, 0x5f, 0xf9, 0x08, 0x2e, 0xd3, 0x23, 0x53, 0xd4, 0x37, 0x4d, 0x73, 0x01, 0xcd, 0xa1, 0xd2,
    0x3c, 0x43, 0x1f, 0x46, 0x98, 0x59, 0x9d, 0xda, 0x02, 0x45, 0x18, 0x24, 0xff, 0x36, 0x97, 0x52,
    0x59, 0x36, 0x47, 0xcc, 0x3d, 0xdc, 0x19, 0x7d, 0xe9, 0x85, 0xe4, 0x3d, 0x13, 0x6c, 0xdc, 0xfc,
    0x6b, 0xd5, 0x40, 0x9c, 0xd2, 0xf4, 0x50, 0x82, 0x11, 0x42, 0xa5, 0xe6, 0xf8, 0xeb, 0x1c, 0x3a,
    0xb5, 0xd0, 0x48, 0x4b, 0x81, 0x29, 0xfc, 0xf1, 0x7b, 0xce, 0x4f, 0x7f, 0x33, 0x32, 0x1c, 0x3c,
    0xb3, 0xdb, 0xb1, 0x4a, 0x90, 0x5e, 0x7b, 0x2b, 0x3e, 0x93, 0xbe, 0x47, 0x08, 0xcb, 0xcc, 0x82,
];

/// Reasons a DSA key could not be imported or generated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DsaError {
    /// The public key has the wrong length or is outside `1 < y < p - 1`.
    PublicKey,
    /// The private scalar has the wrong length or is outside `0 < x < q`.
    PrivateKey,
    /// A signature component could not be encoded in its fixed width.
    Signature,
    /// The operating system did not provide usable random bytes.
    Entropy,
}
impl std::fmt::Display for DsaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "dsa: {self:?}")
    }
}
impl std::error::Error for DsaError {}

struct Params {
    p: BigUint,
    q: BigUint,
    g: BigUint,
}
fn params() -> &'static Params {
    static PARAMS: OnceLock<Params> = OnceLock::new();
    PARAMS.get_or_init(|| Params {
        p: BigUint::from_bytes_be(&P_BYTES),
        q: BigUint::from_bytes_be(&Q_BYTES),
        g: BigUint::from_bytes_be(&G_BYTES),
    })
}

fn fixed(value: &BigUint, len: usize) -> Result<Vec<u8>, DsaError> {
    let bytes = value.to_bytes_be();
    if bytes.len() > len {
        return Err(DsaError::Signature);
    }
    let mut out = vec![0u8; len];
    out[len - bytes.len()..].copy_from_slice(&bytes);
    Ok(out)
}

fn digest_z(message: &[u8]) -> BigUint {
    let digest = Sha1::digest(message);
    BigUint::from_bytes_be(&digest) % &params().q
}

/// Validated 128-byte I2P DSA public key (`y` big-endian, zero padded).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DsaPublicKey {
    y: BigUint,
}
impl DsaPublicKey {
    /// Import a 128-byte big-endian I2P DSA public key.
    ///
    /// Returns [`DsaError::PublicKey`] when the slice has the wrong length or
    /// the value is outside the valid range `1 < y < p - 1`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DsaError> {
        if bytes.len() != PUBLIC_KEY_LEN {
            return Err(DsaError::PublicKey);
        }
        let y = BigUint::from_bytes_be(bytes);
        let p = &params().p;
        if y <= BigUint::from(1u8) || y >= p - BigUint::from(1u8) {
            return Err(DsaError::PublicKey);
        }
        Ok(Self { y })
    }
    /// Export the public key as 128 big-endian bytes, zero-padded on the left.
    pub fn to_bytes(&self) -> Vec<u8> {
        fixed(&self.y, PUBLIC_KEY_LEN).expect("validated public key")
    }
    /// Verify a raw 40-byte `r || s` DSA-SHA1 signature over `message`.
    ///
    /// Malformed lengths and out-of-range components return `false` rather
    /// than panicking; callers handling untrusted input should treat `false`
    /// as a failed signature check.
    pub fn verify_sha1(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != SIGNATURE_LEN {
            return false;
        }
        let p = params();
        let r = BigUint::from_bytes_be(&signature[..20]);
        let s = BigUint::from_bytes_be(&signature[20..]);
        let zero = BigUint::from(0u8);
        if r == zero || r >= p.q || s == zero || s >= p.q {
            return false;
        }
        let Some(w) = mod_inverse(&s, &p.q) else {
            return false;
        };
        let z = digest_z(message);
        let u1 = (&z * &w) % &p.q;
        let u2 = (&r * &w) % &p.q;
        let v = ((p.g.modpow(&u1, &p.p) * self.y.modpow(&u2, &p.p)) % &p.p) % &p.q;
        v == r
    }
}

/// Legacy DSA private scalar (`x`, 20-byte big-endian).
pub struct DsaPrivateKey {
    x: Zeroizing<[u8; PRIVATE_KEY_LEN]>,
}
impl std::fmt::Debug for DsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DsaPrivateKey(..)")
    }
}
impl DsaPrivateKey {
    /// Import a 20-byte big-endian private scalar.
    ///
    /// Returns [`DsaError::PrivateKey`] for the wrong length or a value outside
    /// the valid range `0 < x < q`. The source slice is copied into zeroizing
    /// storage; callers should still wipe their own buffer after use.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DsaError> {
        if bytes.len() != PRIVATE_KEY_LEN {
            return Err(DsaError::PrivateKey);
        }
        let x = BigUint::from_bytes_be(bytes);
        if x == BigUint::from(0u8) || x >= params().q {
            return Err(DsaError::PrivateKey);
        }
        let mut out = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
        out.copy_from_slice(bytes);
        Ok(Self { x: out })
    }
    /// Generate a fresh private scalar from OS entropy.
    ///
    /// Retries a bounded number of times when a sample falls outside `0 < x < q`
    /// and returns [`DsaError::Entropy`] if the OS random source fails.
    pub fn generate() -> Result<Self, DsaError> {
        let q = &params().q;
        for _ in 0..64 {
            let mut bytes = Zeroizing::new([0u8; PRIVATE_KEY_LEN]);
            crate::modern::rng::fill_random(&mut *bytes).map_err(|_| DsaError::Entropy)?;
            let candidate = BigUint::from_bytes_be(&*bytes);
            if candidate != BigUint::from(0u8) && candidate < *q {
                return Ok(Self { x: bytes });
            }
        }
        Err(DsaError::Entropy)
    }
    /// Export the private scalar as 20 big-endian bytes inside a zeroizing
    /// wrapper. The wrapper wipes the bytes when dropped.
    pub fn to_bytes(&self) -> Zeroizing<[u8; PRIVATE_KEY_LEN]> {
        Zeroizing::new(*self.x)
    }
    /// Compute the matching public key `y = g^x mod p`.
    pub fn public_key(&self) -> DsaPublicKey {
        let p = params();
        let x = BigUint::from_bytes_be(&*self.x);
        DsaPublicKey {
            y: p.g.modpow(&x, &p.p),
        }
    }
    /// Deterministic RFC 6979 DSA-SHA1 signature (`r || s`, 40 bytes).
    pub fn sign_sha1(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        let digest = Sha1::digest(message);
        let z = BigUint::from_bytes_be(&digest) % &params().q;
        let z_octets = fixed(&z, PRIVATE_KEY_LEN).expect("q is 160 bits");
        let x_octets = &self.x[..];
        let mut v = [0x01u8; PRIVATE_KEY_LEN];
        let mut k = [0x00u8; PRIVATE_KEY_LEN];
        k = hmac_sha1(&k, &[&v, &[0x00], x_octets, &z_octets]);
        v = hmac_sha1(&k, &[&v]);
        k = hmac_sha1(&k, &[&v, &[0x01], x_octets, &z_octets]);
        v = hmac_sha1(&k, &[&v]);
        let p = params();
        let d = BigUint::from_bytes_be(x_octets);
        for _ in 0..128 {
            v = hmac_sha1(&k, &[&v]);
            let candidate = BigUint::from_bytes_be(&v);
            if candidate != BigUint::from(0u8) && candidate < p.q {
                let r = p.g.modpow(&candidate, &p.p) % &p.q;
                if r != BigUint::from(0u8)
                    && let Some(k_inv) = mod_inverse(&candidate, &p.q)
                {
                    let s = (k_inv * ((&z + &d * &r) % &p.q)) % &p.q;
                    if s != BigUint::from(0u8) {
                        let mut out = [0u8; SIGNATURE_LEN];
                        let r_bytes = fixed(&r, 20).expect("r < q < 2^160");
                        let s_bytes = fixed(&s, 20).expect("s < q < 2^160");
                        out[..20].copy_from_slice(&r_bytes);
                        out[20..].copy_from_slice(&s_bytes);
                        return out;
                    }
                }
            }
            k = hmac_sha1(&k, &[&v, &[0x00]]);
            v = hmac_sha1(&k, &[&v]);
        }
        unreachable!("RFC 6979 retry bound exhausted")
    }
}

/// Verify raw `r || s` DSA-SHA1 signature against a 128-byte I2P public key.
pub fn verify_sha1(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    DsaPublicKey::from_bytes(public_key).is_ok_and(|key| key.verify_sha1(message, signature))
}

fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> [u8; PRIVATE_KEY_LEN] {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn mod_inverse(value: &BigUint, modulus: &BigUint) -> Option<BigUint> {
    let one = BigUint::from(1u8);
    let zero = BigUint::from(0u8);
    let mut t = zero.clone();
    let mut new_t = one.clone();
    let mut r = modulus.clone();
    let mut new_r = value % modulus;
    while new_r != zero {
        let q = &r / &new_r;
        let reduced = (&q * &new_t) % modulus;
        let next_t = if t >= reduced {
            &t - reduced
        } else {
            &t + modulus - reduced
        };
        t = new_t;
        new_t = next_t;
        let next_r = &r - &q * &new_r;
        r = new_r;
        new_r = next_r;
    }
    (r == one).then_some(t)
}
