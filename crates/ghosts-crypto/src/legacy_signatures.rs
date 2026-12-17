//! Legacy signature verifier subset required for SU3/reseed: raw RSA modular
//! verification with SHA-512 right-aligned digest (RSA-SHA512-4096 in i2pd)
//! plus minimal DER X.509/SubjectPublicKeyInfo RSA public-key extraction.
//! No signing, no PKCS#1 padding; inputs are bounded and public-key only.
use num_bigint::BigUint;
use sha2::{Digest, Sha512};

pub const MAX_RSA_BITS: usize = 8192;
pub const MAX_DER_LEN: usize = 16 * 1024;
pub const SHA512_LEN: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Der,
    UnsupportedKey,
    SignatureLength,
    InvalidSignature,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "legacy signature: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Clone)]
pub struct RsaPublicKey {
    modulus: BigUint,
    exponent: BigUint,
    size_bytes: usize,
}
impl RsaPublicKey {
    pub fn new(modulus: &[u8], exponent: &[u8]) -> Result<Self, Error> {
        let modulus = strip_positive(modulus)?;
        let exponent = strip_positive(exponent)?;
        let bits = modulus.iter().position(|b| *b != 0).map_or(0, |i| {
            (modulus.len() - i - 1) * 8 + (8 - modulus[i].leading_zeros() as usize)
        });
        if !(512..=MAX_RSA_BITS).contains(&bits) || exponent.len() > 4 {
            return Err(Error::UnsupportedKey);
        }
        let modulus = BigUint::from_bytes_be(modulus);
        let exponent = BigUint::from_bytes_be(exponent);
        if exponent < BigUint::from(3u32) || !exponent.bit(0) {
            return Err(Error::UnsupportedKey);
        }
        let size_bytes = modulus.to_bytes_be().len();
        Ok(Self {
            modulus,
            exponent,
            size_bytes,
        })
    }
    pub fn from_der_spki(der: &[u8]) -> Result<Self, Error> {
        if der.len() > MAX_DER_LEN {
            return Err(Error::Der);
        }
        let (tag, content, rest) = tlv(der)?;
        if tag != 0x30 || !rest.is_empty() {
            return Err(Error::Der);
        }
        Self::from_spki_content(content)
    }
    fn from_spki_content(content: &[u8]) -> Result<Self, Error> {
        let (tag, _, rest) = tlv(content)?;
        if tag != 0x30 {
            return Err(Error::Der);
        }
        let (tag, bitstring, rest) = tlv(rest)?;
        if tag != 0x03 || !rest.is_empty() || bitstring.first() != Some(&0) {
            return Err(Error::Der);
        }
        let (tag, key, rest) = tlv(&bitstring[1..])?;
        if tag != 0x30 || !rest.is_empty() {
            return Err(Error::Der);
        }
        let (tag, modulus, rest) = tlv(key)?;
        if tag != 0x02 {
            return Err(Error::Der);
        }
        let (tag, exponent, rest) = tlv(rest)?;
        if tag != 0x02 || !rest.is_empty() {
            return Err(Error::Der);
        }
        Self::new(modulus, exponent)
    }
    /// Extract the RSA public key from an X.509 certificate (DER).
    pub fn from_x509_der(der: &[u8]) -> Result<Self, Error> {
        RsaCertificate::from_x509_der(der).map(|cert| cert.key)
    }
    /// Verify i2pd SU3 raw RSA signature: `sig^e mod n`, right-aligned SHA-512
    /// digest over the signed prefix must equal `digest`.
    pub fn verify_raw_digest(&self, digest: &[u8; SHA512_LEN], signature: &[u8]) -> bool {
        if signature.is_empty() || signature.len() > self.size_bytes + 8 {
            return false;
        }
        let value = BigUint::from_bytes_be(signature);
        if value >= self.modulus {
            return false;
        }
        let recovered = value.modpow(&self.exponent, &self.modulus).to_bytes_be();
        if recovered.len() > signature.len() || signature.len() < SHA512_LEN {
            return false;
        }
        let mut buffer = vec![0u8; signature.len()];
        buffer[signature.len() - recovered.len()..].copy_from_slice(&recovered);
        buffer[signature.len() - SHA512_LEN..] == digest[..]
    }
    pub fn verify_su3(&self, signed: &[u8], signature: &[u8]) -> bool {
        let digest: [u8; SHA512_LEN] = Sha512::digest(signed).into();
        self.verify_raw_digest(&digest, signature)
    }
}

fn strip_positive(bytes: &[u8]) -> Result<&[u8], Error> {
    if bytes.len() > 1024 {
        return Err(Error::UnsupportedKey);
    }
    let mut bytes = bytes;
    if bytes.first() == Some(&0) {
        bytes = &bytes[1..];
    }
    if bytes.is_empty() {
        return Err(Error::UnsupportedKey);
    }
    Ok(bytes)
}

fn tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), Error> {
    if input.len() < 2 {
        return Err(Error::Der);
    }
    let tag = input[0];
    if tag & 0x1f == 0x1f {
        return Err(Error::Der);
    }
    let len_byte = input[1];
    let (len, offset) = if len_byte < 0x80 {
        (usize::from(len_byte), 2)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(Error::Der);
        }
        let mut len = 0usize;
        for byte in &input[2..2 + count] {
            len = len
                .checked_mul(256)
                .and_then(|v| v.checked_add(usize::from(*byte)))
                .ok_or(Error::Der)?;
        }
        if len < 0x80 {
            return Err(Error::Der);
        }
        (len, 2 + count)
    };
    let end = offset.checked_add(len).ok_or(Error::Der)?;
    if end > input.len() {
        return Err(Error::Der);
    }
    Ok((tag, &input[offset..end], &input[end..]))
}

/// Minimal X.509 certificate view used by SU3 reseed trust: RSA public key and
/// issuer common name (CN), matching i2pd's `LoadCertificate` extraction.
#[derive(Clone)]
pub struct RsaCertificate {
    common_name: String,
    key: RsaPublicKey,
}
impl RsaCertificate {
    pub fn from_x509_der(der: &[u8]) -> Result<Self, Error> {
        if der.len() > MAX_DER_LEN {
            return Err(Error::Der);
        }
        let (tag, cert, rest) = tlv(der)?;
        if tag != 0x30 || !rest.is_empty() {
            return Err(Error::Der);
        }
        let (tag, tbs, _) = tlv(cert)?;
        if tag != 0x30 {
            return Err(Error::Der);
        }
        let mut rest = tbs;
        // Optional [0] EXPLICIT version.
        let (tag, _, next) = tlv(rest)?;
        if tag == 0xa0 {
            rest = next;
        }
        // serialNumber INTEGER, signature AlgorithmIdentifier SEQUENCE.
        let (tag, _, next) = tlv(rest)?;
        if tag != 0x02 {
            return Err(Error::Der);
        }
        rest = next;
        let (tag, _, next) = tlv(rest)?;
        if tag != 0x30 {
            return Err(Error::Der);
        }
        rest = next;
        let (tag, issuer, next) = tlv(rest)?;
        if tag != 0x30 {
            return Err(Error::Der);
        }
        let common_name = issuer_common_name(issuer)?;
        rest = next;
        // validity SEQUENCE, subject Name SEQUENCE.
        for _ in 0..2 {
            let (tag, _, next) = tlv(rest)?;
            if tag != 0x30 {
                return Err(Error::Der);
            }
            rest = next;
        }
        let (tag, spki, _next) = tlv(rest)?;
        if tag != 0x30 {
            return Err(Error::Der);
        }
        let key = RsaPublicKey::from_spki_content(spki)?;
        Ok(Self { common_name, key })
    }
    pub fn common_name(&self) -> &str {
        &self.common_name
    }
    pub fn public_key(&self) -> &RsaPublicKey {
        &self.key
    }
}

fn issuer_common_name(name: &[u8]) -> Result<String, Error> {
    let mut rest = name;
    while !rest.is_empty() {
        let (tag, set, next) = tlv(rest)?;
        if tag != 0x31 {
            return Err(Error::Der);
        }
        rest = next;
        let mut atvs = set;
        while !atvs.is_empty() {
            let (tag, atv, next) = tlv(atvs)?;
            if tag != 0x30 {
                return Err(Error::Der);
            }
            atvs = next;
            let (tag, oid, after_oid) = tlv(atv)?;
            if tag != 0x06 {
                return Err(Error::Der);
            }
            let (tag, value, end) = tlv(after_oid)?;
            if !end.is_empty() {
                return Err(Error::Der);
            }
            if oid == [0x55, 0x04, 0x03] {
                if value.is_empty() || value.len() > 255 {
                    return Err(Error::Der);
                }
                let text = match tag {
                    0x0c | 0x13 | 0x16 => std::str::from_utf8(value).map_err(|_| Error::Der)?,
                    _ => return Err(Error::Der),
                };
                if text.contains('\0') || text.chars().any(char::is_control) {
                    return Err(Error::Der);
                }
                return Ok(text.to_owned());
            }
        }
    }
    Err(Error::Der)
}
