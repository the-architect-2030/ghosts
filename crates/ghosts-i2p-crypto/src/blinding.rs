//! M13 public-point mapping for the offline I2P IK profile.
//! Only the representative travels on the wire. Hash the decoded point.
//! Clamped ephemeral keys do not give a uniform whole-group distribution.
use crate::modern::{
    reddsa::RedDsaPrivate,
    rng::random_array,
    x25519::{X25519Private, X25519Public},
};
use crate::symmetric::{
    hash::{sha256_parts, sha512},
    kdf::hkdf_sha256,
};
use curve25519_dalek::{
    constants::ED25519_BASEPOINT_POINT, edwards::CompressedEdwardsY, scalar::Scalar,
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Entropy,
    Exhausted,
    Invalid,
    UnsupportedSignature,
    MalformedAddress,
    Crypto,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "blinding: {self:?}")
    }
}
impl std::error::Error for Error {}

/// The reference accepts r <= (p-1)/2 = 2^254 - 10. The top two bits
/// are random padding. DH must still reject low-order inputs.
pub fn decode(mut bytes: [u8; 32]) -> Result<X25519Public, Error> {
    bytes[31] &= 0x3f;
    if bytes[31] == 0x3f && bytes[1..31] == [0xff; 30] && bytes[0] > 0xf6 {
        return Err(Error::Invalid);
    }
    Ok(X25519Public::from_bytes(elligator2::from_representative(
        &bytes,
    )))
}

/// Sample fresh clamped M10 keys, discarding ineligible candidates.
pub fn generate() -> Result<(X25519Private, [u8; 32]), Error> {
    for _ in 0..64 {
        let private = X25519Private::generate().map_err(|_| Error::Entropy)?;
        let point = private.public_key();
        let [tweak] = random_array().map_err(|_| Error::Entropy)?;
        if let Some(rep) = elligator2::to_representative(point.as_bytes(), tweak) {
            if decode(rep)? != point {
                return Err(Error::Invalid);
            }
            return Ok((private, rep));
        }
    }
    Err(Error::Exhausted)
}

/// Ed25519 signing key type (identity/destination key).
pub const SIGNING_KEY_TYPE_EDDSA: u16 = 7;
/// RedDSA over Ed25519 signing key type used for blinded keys.
pub const SIGNING_KEY_TYPE_REDDSA: u16 = 11;
pub const B33_TWO_BYTES_SIGTYPE_FLAG: u8 = 0x01;
pub const B33_PER_CLIENT_AUTH_FLAG: u8 = 0x04;

fn crc32(data: &[u8]) -> u32 {
    // IEEE 802.3 CRC-32 used by i2pd Blinding.cpp via zlib.
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn base32_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &byte in input {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits != 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

fn base32_decode(text: &str) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    let mut saw_padding = false;
    for byte in text.bytes() {
        let value = match byte {
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            b'=' => {
                saw_padding = true;
                continue;
            }
            _ => return Err(Error::MalformedAddress),
        };
        if saw_padding {
            return Err(Error::MalformedAddress);
        }
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 {
        return Err(Error::MalformedAddress);
    }
    if bits != 0 && (buffer & ((1u32 << bits) - 1)) != 0 {
        return Err(Error::MalformedAddress);
    }
    Ok(out)
}

/// UTC date in i2pd's `YYYYMMDD` ASCII form.
pub fn date_string(unix_seconds: u64) -> [u8; 8] {
    // Civil date from days since epoch (Howard Hinnant's algorithm).
    let days = (unix_seconds / 86_400) as i64;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    let mut out = [b'0'; 8];
    let values = [year, month, day];
    let mut offset = 0;
    for (i, value) in values.iter().enumerate() {
        let width = if i == 0 { 4 } else { 2 };
        let mut value = *value;
        for position in (0..width).rev() {
            out[offset + position] = b'0' + (value % 10) as u8;
            value /= 10;
        }
        offset += width;
    }
    out
}

fn is_supported_sig_type(sig_type: u16) -> bool {
    matches!(sig_type, SIGNING_KEY_TYPE_EDDSA | SIGNING_KEY_TYPE_REDDSA)
}

/// A destination key prepared for LeaseSet2 blinding/address derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlindedPublicKey {
    sig_type: u16,
    blinded_sig_type: u16,
    client_auth: bool,
    public_key: [u8; 32],
}

impl BlindedPublicKey {
    /// Creates a blinded-key descriptor from an Ed25519 or RedDSA public key.
    pub fn new(public_key: [u8; 32], sig_type: u16, client_auth: bool) -> Result<Self, Error> {
        if !is_supported_sig_type(sig_type) {
            return Err(Error::UnsupportedSignature);
        }
        let compressed = CompressedEdwardsY(public_key);
        let point = compressed.decompress().ok_or(Error::Invalid)?;
        if point.compress().to_bytes() != public_key
            || point.is_small_order()
            || !point.is_torsion_free()
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            sig_type,
            blinded_sig_type: SIGNING_KEY_TYPE_REDDSA,
            client_auth,
            public_key,
        })
    }

    /// Parses an i2pd b33 address (raw lowercase Base32 without `.b32.i2p`).
    pub fn from_b33(text: &str) -> Result<Self, Error> {
        let bytes = base32_decode(text)?;
        if bytes.len() < 35 || bytes.len() > 40 {
            return Err(Error::MalformedAddress);
        }
        let checksum = crc32(&bytes[3..]);
        let mut header = [bytes[0], bytes[1], bytes[2]];
        header[0] ^= checksum as u8;
        header[1] ^= (checksum >> 8) as u8;
        header[2] ^= (checksum >> 16) as u8;
        let flags = header[0];
        if flags & !(B33_TWO_BYTES_SIGTYPE_FLAG | B33_PER_CLIENT_AUTH_FLAG) != 0 {
            return Err(Error::MalformedAddress);
        }
        let (sig_type, blinded_sig_type, offset) = if flags & B33_TWO_BYTES_SIGTYPE_FLAG != 0 {
            if bytes.len() != 37 {
                return Err(Error::MalformedAddress);
            }
            (
                u16::from_be_bytes([header[1], header[2]]),
                u16::from_be_bytes([bytes[3], bytes[4]]),
                5usize,
            )
        } else {
            if bytes.len() != 35 {
                return Err(Error::MalformedAddress);
            }
            (u16::from(header[1]), u16::from(header[2]), 3usize)
        };
        if !is_supported_sig_type(sig_type) || blinded_sig_type != SIGNING_KEY_TYPE_REDDSA {
            return Err(Error::UnsupportedSignature);
        }
        let public_key: [u8; 32] = bytes[offset..offset + 32]
            .try_into()
            .map_err(|_| Error::MalformedAddress)?;
        let mut parsed = Self::new(public_key, sig_type, flags & B33_PER_CLIENT_AUTH_FLAG != 0)?;
        parsed.blinded_sig_type = blinded_sig_type;
        Ok(parsed)
    }

    /// Serializes to raw lowercase b33 Base32 (no `.b32.i2p` suffix).
    pub fn to_b33(&self) -> Result<String, Error> {
        if self.sig_type > 0xff || self.blinded_sig_type > 0xff {
            return Err(Error::UnsupportedSignature);
        }
        let mut bytes = [0u8; 35];
        bytes[0] = if self.client_auth {
            B33_PER_CLIENT_AUTH_FLAG
        } else {
            0
        };
        bytes[1] = self.sig_type as u8;
        bytes[2] = self.blinded_sig_type as u8;
        bytes[3..].copy_from_slice(&self.public_key);
        let checksum = crc32(&bytes[3..]);
        bytes[0] ^= checksum as u8;
        bytes[1] ^= (checksum >> 8) as u8;
        bytes[2] ^= (checksum >> 16) as u8;
        Ok(base32_encode(&bytes))
    }

    pub fn sig_type(&self) -> u16 {
        self.sig_type
    }
    pub fn blinded_sig_type(&self) -> u16 {
        self.blinded_sig_type
    }
    pub fn client_auth(&self) -> bool {
        self.client_auth
    }
    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }

    fn alpha(&self, date: &[u8; 8]) -> Zeroizing<[u8; 64]> {
        let st_a = self.sig_type.to_be_bytes();
        let st_a1 = self.blinded_sig_type.to_be_bytes();
        let salt = sha256_parts(&[b"I2PGenerateAlpha", &self.public_key, &st_a, &st_a1]);
        let mut seed = Zeroizing::new([0u8; 64]);
        // 64 bytes is well within HKDF-SHA-256's expansion limit.
        let _ = hkdf_sha256(&salt, date, b"i2pblinding1", &mut seed[..]);
        seed
    }

    /// Computes the daily blinded signing public key for `date` (`YYYYMMDD`).
    pub fn blinded_public(&self, date: &[u8; 8]) -> Result<[u8; 32], Error> {
        let seed = self.alpha(date);
        let alpha = Scalar::from_bytes_mod_order_wide(&seed);
        let original = CompressedEdwardsY(self.public_key)
            .decompress()
            .ok_or(Error::Invalid)?;
        let blinded = original + ED25519_BASEPOINT_POINT * alpha;
        Ok(blinded.compress().to_bytes())
    }

    /// Blinds a private key for `date`, returning `(blinded scalar, public key)`.
    ///
    /// For Ed25519 identities `private` is the 32-byte seed; for RedDSA it is
    /// the canonical scalar bytes. The returned scalar is suitable for RedDSA.
    pub fn blind_private(
        &self,
        private: &[u8; 32],
        date: &[u8; 8],
    ) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), Error> {
        let seed = self.alpha(date);
        let alpha = Scalar::from_bytes_mod_order_wide(&seed);
        let base = match self.sig_type {
            SIGNING_KEY_TYPE_EDDSA => {
                let mut expanded = Zeroizing::new(sha512(private));
                expanded[0] &= 0xf8;
                expanded[31] &= 0x3f;
                expanded[31] |= 0x40;
                let mut scalar_bytes = [0u8; 32];
                scalar_bytes.copy_from_slice(&expanded[..32]);
                Scalar::from_bytes_mod_order(scalar_bytes)
            }
            SIGNING_KEY_TYPE_REDDSA => {
                Option::<Scalar>::from(Scalar::from_canonical_bytes(*private))
                    .ok_or(Error::Invalid)?
            }
            _ => return Err(Error::UnsupportedSignature),
        };
        let blinded_scalar = base + alpha;
        if blinded_scalar == Scalar::ZERO {
            return Err(Error::Invalid);
        }
        let public = RedDsaPrivate::from_scalar(blinded_scalar).public_key();
        let scalar_bytes = Zeroizing::new(blinded_scalar.to_bytes());
        Ok((scalar_bytes, *public.as_bytes()))
    }

    /// SHA-256 credential binding the original key and signing types.
    pub fn credential(&self) -> [u8; 32] {
        let st_a = self.sig_type.to_be_bytes();
        let st_a1 = self.blinded_sig_type.to_be_bytes();
        sha256_parts(&[b"credential", &self.public_key, &st_a, &st_a1])
    }

    /// SHA-256 subcredential binding the credential and blinded public key.
    pub fn subcredential(&self, blinded_public: &[u8; 32]) -> [u8; 32] {
        let credential = self.credential();
        sha256_parts(&[b"subcredential", &credential, blinded_public])
    }

    /// NetDb key for a blinded LeaseSet on `date`.
    pub fn store_hash(&self, date: &[u8; 8]) -> Result<[u8; 32], Error> {
        let blinded = self.blinded_public(date)?;
        let st_a1 = self.blinded_sig_type.to_be_bytes();
        Ok(sha256_parts(&[&st_a1, &blinded]))
    }
}
