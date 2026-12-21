//! Fixed-width I2P ElGamal formats. No modular arithmetic or secret exponents.
//! RFC 3526 §3 MODP group 14, checked against pinned Crypto.cpp elgp_.
use crate::{modern::rng::random_array, symmetric::hash::sha256};
use num_bigint::BigUint;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MODULUS: [u8; 256] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D, 0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05,
    0x98, 0xDA, 0x48, 0x36, 0x1C, 0x55, 0xD3, 0x9A, 0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96, 0x1C, 0x62, 0xF3, 0x56, 0x20, 0x85, 0x52, 0xBB,
    0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D, 0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04,
    0xF1, 0x74, 0x6C, 0x08, 0xCA, 0x18, 0x21, 0x7C, 0x32, 0x90, 0x5E, 0x46, 0x2E, 0x36, 0xCE, 0x3B,
    0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03, 0x9B, 0x27, 0x83, 0xA2, 0xEC, 0x07, 0xA2, 0x8F,
    0xB5, 0xC5, 0x5D, 0xF0, 0x6F, 0x4C, 0x52, 0xC9, 0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18,
    0x39, 0x95, 0x49, 0x7C, 0xEA, 0x95, 0x6A, 0xE5, 0x15, 0xD2, 0x26, 0x18, 0x98, 0xFA, 0x05, 0x10,
    0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAC, 0xAA, 0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];
pub const CIPHERTEXT_LEN: usize = 514;
pub const RECOVERED_LEN: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length,
    Padding,
    Element,
    InvalidBlock,
    Entropy,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "legacy encryption: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Structural range check only. Subgroup validation is a provider requirement.
pub struct PublicElement<'a>(&'a [u8; 256]);
impl<'a> PublicElement<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let value: &[u8; 256] = bytes.try_into().map_err(|_| Error::Length)?;
        let mut two = [0; 256];
        two[255] = 2;
        let mut upper = MODULUS;
        upper[255] -= 1;
        if value < &two || value >= &upper {
            return Err(Error::Element);
        }
        Ok(Self(value))
    }
    pub fn bytes(&self) -> &'a [u8; 256] {
        self.0
    }
}

/// Exactly two positive 257-byte big-endian integers with zero sign bytes.
pub struct Ciphertext<'a> {
    pub a: PublicElement<'a>,
    b: &'a [u8; 256],
}
impl<'a> Ciphertext<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() != CIPHERTEXT_LEN {
            return Err(Error::Length);
        }
        if bytes[0] != 0 || bytes[257] != 0 {
            return Err(Error::Padding);
        }
        let a = bytes[1..257].try_into().map_err(|_| Error::Length)?;
        let b: &[u8; 256] = bytes[258..].try_into().map_err(|_| Error::Length)?;
        Self::from_components(a, b)
    }
    /// Validate the fixed-width output components supplied by an encryption provider.
    pub fn from_components(a: &'a [u8; 256], b: &'a [u8; 256]) -> Result<Self, Error> {
        let a = PublicElement::parse(a)?;
        // b is a masked message, not a public key.
        if b == &[0; 256] || b >= &MODULUS {
            return Err(Error::Element);
        }
        Ok(Self { a, b })
    }
    /// Include both sign octets even when a component has leading zeroes.
    pub fn encode(&self) -> [u8; CIPHERTEXT_LEN] {
        let mut bytes = [0; CIPHERTEXT_LEN];
        bytes[1..257].copy_from_slice(self.a.bytes());
        bytes[258..].copy_from_slice(self.b);
        bytes
    }
    pub fn b(&self) -> &'a [u8; 256] {
        self.b
    }
}

/// Accept only the full fixed-width recovered integer. Its hash is not a MAC.
/// All secret-dependent validation failures share one error.
pub fn unpack(block: &[u8; RECOVERED_LEN]) -> Result<Zeroizing<[u8; 222]>, Error> {
    let hash = Zeroizing::new(sha256(&block[33..]));
    let ok = !block[0].ct_eq(&0) & hash[..].ct_eq(&block[1..33]);
    if !bool::from(ok) {
        return Err(Error::InvalidBlock);
    }
    let mut data = Zeroizing::new([0; 222]);
    data.copy_from_slice(&block[33..]);
    Ok(data)
}

/// Pinned i2pd uses FF; modern peers may instead supply any nonzero marker.
pub fn pack(data: &[u8; 222]) -> Zeroizing<[u8; RECOVERED_LEN]> {
    let mut out = Zeroizing::new([0; RECOVERED_LEN]);
    out[0] = 0xff;
    out[1..33].copy_from_slice(&sha256(data));
    out[33..].copy_from_slice(data);
    out
}

fn modulus_big() -> BigUint {
    BigUint::from_bytes_be(&MODULUS)
}
fn fixed_256(value: &BigUint) -> Result<[u8; 256], Error> {
    let bytes = value.to_bytes_be();
    if bytes.len() > 256 {
        return Err(Error::Element);
    }
    let mut out = [0u8; 256];
    out[256 - bytes.len()..].copy_from_slice(&bytes);
    Ok(out)
}

/// Deterministic ElGamal encryption with caller-supplied ephemeral exponent
/// (for fixtures); validates the public key element and appends packed block.
pub fn encrypt_with_k(
    key: &[u8; 256],
    data: &Zeroizing<[u8; 222]>,
    k: &[u8; 256],
) -> Result<Zeroizing<[u8; CIPHERTEXT_LEN]>, Error> {
    let y = PublicElement::parse(key)?;
    let p = modulus_big();
    let exponent = BigUint::from_bytes_be(k);
    if exponent == BigUint::from(0u8) || exponent >= p {
        return Err(Error::Element);
    }
    let g = BigUint::from(2u8);
    let a = g.modpow(&exponent, &p);
    let y = BigUint::from_bytes_be(y.bytes());
    let shared = y.modpow(&exponent, &p);
    let m = pack(data);
    let m = BigUint::from_bytes_be(&m[..]);
    let b = (shared * m) % &p;
    let a_bytes = fixed_256(&a)?;
    let b_bytes = fixed_256(&b)?;
    let ciphertext = Ciphertext::from_components(&a_bytes, &b_bytes)?;
    Ok(Zeroizing::new(ciphertext.encode()))
}

/// Encrypt one 222-byte block with OS-random ephemeral exponent.
pub fn encrypt(
    key: &[u8; 256],
    data: &Zeroizing<[u8; 222]>,
) -> Result<Zeroizing<[u8; CIPHERTEXT_LEN]>, Error> {
    let limit = modulus_big() - BigUint::from(1u8);
    for _ in 0..8 {
        let bytes: [u8; 256] = random_array().map_err(|_| Error::Entropy)?;
        let k = BigUint::from_bytes_be(&bytes);
        if k != BigUint::from(0u8) && k < limit {
            return encrypt_with_k(key, data, &bytes);
        }
    }
    Err(Error::Entropy)
}

/// Decrypt one fixed-width ciphertext and validate the packed block hash.
pub fn decrypt(
    private: &[u8; 256],
    encrypted: &[u8; CIPHERTEXT_LEN],
) -> Result<Zeroizing<[u8; 222]>, Error> {
    let ciphertext = Ciphertext::parse(encrypted)?;
    let p = modulus_big();
    let limit = &p - BigUint::from(1u8);
    let x = BigUint::from_bytes_be(private);
    if x == BigUint::from(0u8) || x >= limit {
        return Err(Error::Element);
    }
    let exponent = &limit - &x;
    let a = BigUint::from_bytes_be(ciphertext.a.bytes());
    let b = BigUint::from_bytes_be(ciphertext.b());
    let mask = a.modpow(&exponent, &p);
    let m = (b * mask) % &p;
    let bytes = m.to_bytes_be();
    if bytes.len() > RECOVERED_LEN {
        return Err(Error::InvalidBlock);
    }
    let mut block = [0u8; RECOVERED_LEN];
    block[RECOVERED_LEN - bytes.len()..].copy_from_slice(&bytes);
    unpack(&block)
}

/// Generate a fresh I2P ElGamal private/public key pair (public key 256 bytes).
pub fn generate_keypair() -> Result<(Zeroizing<[u8; 256]>, [u8; 256]), Error> {
    let p = modulus_big();
    let limit = &p - BigUint::from(1u8);
    let g = BigUint::from(2u8);
    for _ in 0..8 {
        let bytes: [u8; 256] = random_array().map_err(|_| Error::Entropy)?;
        let x = BigUint::from_bytes_be(&bytes);
        if x == BigUint::from(0u8) || x >= limit {
            continue;
        }
        let public = fixed_256(&g.modpow(&x, &p))?;
        return Ok((Zeroizing::new(bytes), public));
    }
    Err(Error::Entropy)
}

/// Fixed-base 4-bit window precomputation table for ElGamal `g^x mod p`.
///
/// The table bounds work/memory (512 nibble windows × 16 entries) for callers
/// that opt into `precomputation.elgamal=true`. It does not make big-integer
/// modular exponentiation constant-time; see M12/M64 documentation.
pub struct Precomputation {
    windows: Vec<[BigUint; 16]>,
}

impl Precomputation {
    pub fn new() -> Self {
        let p = modulus_big();
        let g = BigUint::from(2u8);
        let one = BigUint::from(1u8);
        let mut windows = Vec::with_capacity(512);
        let mut base = g;
        for _ in 0..512 {
            let row: [BigUint; 16] = std::array::from_fn(|exponent| {
                let mut value = one.clone();
                for _ in 0..exponent {
                    value = (&value * &base) % &p;
                }
                value
            });
            base = (&row[15] * &base) % &p;
            windows.push(row);
        }
        Self { windows }
    }

    fn pow_g(&self, exponent: &[u8; 256]) -> BigUint {
        let p = modulus_big();
        let one = BigUint::from(1u8);
        let mut result = one;
        let mut started = false;
        for (byte_index, byte) in exponent.iter().rev().enumerate() {
            for (half, nibble) in [(0usize, byte & 0x0f), (1usize, byte >> 4)] {
                if nibble == 0 {
                    continue;
                }
                let position = byte_index * 2 + half;
                let term = &self.windows[position][usize::from(nibble)];
                result = if started {
                    (&result * term) % &p
                } else {
                    started = true;
                    term.clone()
                };
            }
        }
        result
    }
}

impl Default for Precomputation {
    fn default() -> Self {
        Self::new()
    }
}

/// Deterministic ElGamal encryption using the fixed-base precomputation table
/// for `g^k` while still computing `y^k` directly.
pub fn encrypt_with_k_precomputed(
    key: &[u8; 256],
    data: &Zeroizing<[u8; 222]>,
    k: &[u8; 256],
    precomputation: &Precomputation,
) -> Result<Zeroizing<[u8; CIPHERTEXT_LEN]>, Error> {
    let y = PublicElement::parse(key)?;
    let p = modulus_big();
    let exponent = BigUint::from_bytes_be(k);
    if exponent == BigUint::from(0u8) || exponent >= p {
        return Err(Error::Element);
    }
    let a = precomputation.pow_g(k);
    let y = BigUint::from_bytes_be(y.bytes());
    let shared = y.modpow(&exponent, &p);
    let m = pack(data);
    let m = BigUint::from_bytes_be(&m[..]);
    let b = (shared * m) % &p;
    let a_bytes = fixed_256(&a)?;
    let b_bytes = fixed_256(&b)?;
    let ciphertext = Ciphertext::from_components(&a_bytes, &b_bytes)?;
    Ok(Zeroizing::new(ciphertext.encode()))
}

/// Encrypt one 222-byte block using the precomputation table.
pub fn encrypt_precomputed(
    key: &[u8; 256],
    data: &Zeroizing<[u8; 222]>,
    precomputation: &Precomputation,
) -> Result<Zeroizing<[u8; CIPHERTEXT_LEN]>, Error> {
    let limit = modulus_big() - BigUint::from(1u8);
    for _ in 0..8 {
        let bytes: [u8; 256] = random_array().map_err(|_| Error::Entropy)?;
        let k = BigUint::from_bytes_be(&bytes);
        if k != BigUint::from(0u8) && k < limit {
            return encrypt_with_k_precomputed(key, data, &bytes, precomputation);
        }
    }
    Err(Error::Entropy)
}

/// Generate an ElGamal key pair using the precomputation table for the public key.
pub fn generate_keypair_precomputed(
    precomputation: &Precomputation,
) -> Result<(Zeroizing<[u8; 256]>, [u8; 256]), Error> {
    let p = modulus_big();
    let limit = &p - BigUint::from(1u8);
    for _ in 0..8 {
        let bytes: [u8; 256] = random_array().map_err(|_| Error::Entropy)?;
        let x = BigUint::from_bytes_be(&bytes);
        if x == BigUint::from(0u8) || x >= limit {
            continue;
        }
        let public = fixed_256(&precomputation.pow_g(&bytes))?;
        return Ok((Zeroizing::new(bytes), public));
    }
    Err(Error::Entropy)
}
