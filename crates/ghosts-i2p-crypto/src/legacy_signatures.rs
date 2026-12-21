//! RSA helpers for SU3 reseed archives and legacy identity signatures.
//!
//! # What this module does
//!
//! RSA appears in two different compatibility roles:
//!
//! 1. **SU3/reseed verification (M25):** i2pd signs the archive digest by raw
//!    RSA modular exponentiation of the right-aligned SHA-512 digest (no
//!    PKCS#1 padding). [`RsaPublicKey::verify_su3`] implements that check, and
//!    minimal DER X.509/SPKI parsing extracts the signer key from bundled
//!    certificates.
//! 2. **Legacy identity signatures (M63):** RSASSA-PKCS1-v1_5 with SHA-256,
//!    SHA-384 or SHA-512, key generation, signing and PKCS#1/PKCS#8/SPKI DER
//!    import/export for compatibility identities.
//!
//! # Security notes
//!
//! Parsing and verification are bounded and fail closed on malformed DER or
//! out-of-range keys. Private-key operations use generic `num-bigint`
//! arithmetic and are **not constant-time**; intermediate big integers are not
//! fully wiped. RSA identity wire types 4–6 are a documented Ghosts-I2P
//! compatibility representation because reference i2pd has no RSA identity
//! verifier.
//!
//! # Example
//!
//! ```
//! use ghosts_i2p_crypto::legacy_signatures::{RsaHash, RsaPrivateKey};
//!
//! let key = RsaPrivateKey::generate(512).expect("OS entropy");
//! let signature = key.sign_pkcs1v15(RsaHash::Sha256, b"legacy identity").expect("sign");
//! assert!(key.public_key().verify_pkcs1v15(RsaHash::Sha256, b"legacy identity", &signature));
//! ```
use num_bigint::BigUint;
use sha2::{Digest, Sha256, Sha384, Sha512};
use zeroize::{Zeroize, Zeroizing};

/// Largest RSA modulus accepted, in bits.
pub const MAX_RSA_BITS: usize = 8192;
/// Maximum DER input length for certificates, keys and signatures, in bytes.
pub const MAX_DER_LEN: usize = 16 * 1024;
/// SHA-512 digest length used by SU3 verification, in bytes.
pub const SHA512_LEN: usize = 64;

/// Failure while parsing an RSA key/certificate or producing a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A DER structure was malformed, truncated or had non-canonical fields.
    Der,
    /// The key size, exponent or CRT component set is unsupported or invalid.
    UnsupportedKey,
    /// An encoded signing block did not fit the modulus size.
    SignatureLength,
    /// A signature value was outside the allowed range or could not be encoded.
    InvalidSignature,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "legacy signature: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Validated RSA public key (`n`, `e`) for SU3 and PKCS#1 v1.5 verification.
#[derive(Clone)]
pub struct RsaPublicKey {
    modulus: BigUint,
    exponent: BigUint,
    size_bytes: usize,
}
impl RsaPublicKey {
    /// Build a public key from big-endian modulus and exponent bytes.
    ///
    /// Accepts 512–8192-bit odd moduli and odd exponents >= 3. Leading zero
    /// bytes are ignored; other malformed values return [`Error::UnsupportedKey`].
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
    /// Parse an RSA public key from a DER SubjectPublicKeyInfo structure.
    ///
    /// The SubjectPublicKeyInfo bit string must contain an RSAPublicKey
    /// sequence; trailing bytes and oversized inputs are rejected.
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
    /// Verify an i2pd SU3 archive signature over `signed` with raw SHA-512
    /// modular recovery (no PKCS#1 padding). Any length/range failure returns
    /// `false`.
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
    /// Parse the issuer common name and RSA public key from an X.509
    /// certificate in DER form.
    ///
    /// This is a deliberately minimal view for SU3 trust, not a full X.509
    /// validity/chain validator. Missing, malformed or non-UTF-8 issuer CN
    /// fields are rejected.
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
    /// Return the certificate issuer's common name (CN), used for SU3 signer
    /// matching.
    pub fn common_name(&self) -> &str {
        &self.common_name
    }
    /// Borrow the extracted RSA public key.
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

/// Hash algorithm for RSA identity signature types 4/5/6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaHash {
    /// SHA-256, used with 2048-bit identity keys (type 4).
    Sha256,
    /// SHA-384, used with 3072-bit identity keys (type 5).
    Sha384,
    /// SHA-512, used with 4096-bit identity keys (type 6).
    Sha512,
}
impl RsaHash {
    fn digest(self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(message).to_vec(),
            Self::Sha384 => Sha384::digest(message).to_vec(),
            Self::Sha512 => Sha512::digest(message).to_vec(),
        }
    }
    fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }
}

impl RsaPublicKey {
    /// Export the modulus as minimal big-endian bytes (no sign-padding zero).
    pub fn modulus_bytes(&self) -> Vec<u8> {
        self.modulus.to_bytes_be()
    }
    /// Export the public exponent as minimal big-endian bytes.
    pub fn exponent_bytes(&self) -> Vec<u8> {
        self.exponent.to_bytes_be()
    }
    /// Return the modulus size in bytes (the expected signature length).
    pub fn size_bytes(&self) -> usize {
        self.size_bytes
    }
    fn pkcs1_encoded(&self, hash: RsaHash, message: &[u8]) -> Vec<u8> {
        let digest = hash.digest(message);
        let prefix = hash.digest_info_prefix();
        let mut em = Vec::with_capacity(self.size_bytes);
        em.push(0x00);
        em.push(0x01);
        em.resize(self.size_bytes - prefix.len() - digest.len() - 1, 0xff);
        em.push(0x00);
        em.extend_from_slice(prefix);
        em.extend_from_slice(&digest);
        em
    }
    /// Verify RSASSA-PKCS1-v1_5 with the curve's signature hash.
    pub fn verify_pkcs1v15(&self, hash: RsaHash, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != self.size_bytes {
            return false;
        }
        let em = self.pkcs1_encoded(hash, message);
        let value = BigUint::from_bytes_be(signature);
        if value >= self.modulus {
            return false;
        }
        let recovered = value.modpow(&self.exponent, &self.modulus).to_bytes_be();
        if recovered.len() > self.size_bytes {
            return false;
        }
        let mut padded = vec![0u8; self.size_bytes];
        padded[self.size_bytes - recovered.len()..].copy_from_slice(&recovered);
        padded == em
    }
    /// Export the public key as a DER SubjectPublicKeyInfo structure.
    pub fn to_spki_der(&self) -> Vec<u8> {
        let rsa_oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        let mut modulus = self.modulus.to_bytes_be();
        if modulus.first().is_some_and(|b| b & 0x80 != 0) {
            modulus.insert(0, 0);
        }
        let mut exponent = self.exponent.to_bytes_be();
        if exponent.first().is_some_and(|b| b & 0x80 != 0) {
            exponent.insert(0, 0);
        }
        let mut key = Vec::new();
        key.extend_from_slice(&encode_der(0x02, &modulus));
        key.extend_from_slice(&encode_der(0x02, &exponent));
        let key = encode_der(0x30, &key);
        let mut bits = vec![0u8];
        bits.extend_from_slice(&key);
        let mut spki = Vec::new();
        spki.extend_from_slice(&encode_der(0x30, &encode_der(0x06, &rsa_oid)));
        spki.extend_from_slice(&encode_der(0x03, &bits));
        encode_der(0x30, &spki)
    }
}

fn encode_der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if content.len() < 0x80 {
        out.push(content.len() as u8);
    } else {
        let bytes = content.len().to_be_bytes();
        let start = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len() - 1);
        out.push(0x80 | (bytes.len() - start) as u8);
        out.extend_from_slice(&bytes[start..]);
    }
    out.extend_from_slice(content);
    out
}

/// RSA private key for legacy PKCS#1 v1.5 signing/import/export.
pub struct RsaPrivateKey {
    n: BigUint,
    e: BigUint,
    d: BigUint,
    p: Option<BigUint>,
    q: Option<BigUint>,
    size_bytes: usize,
}
impl std::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RsaPrivateKey({} bits, ..)", self.size_bytes * 8)
    }
}
impl RsaPrivateKey {
    /// Derive the matching public key (`n`, `e`).
    pub fn public_key(&self) -> RsaPublicKey {
        RsaPublicKey {
            modulus: self.n.clone(),
            exponent: self.e.clone(),
            size_bytes: self.size_bytes,
        }
    }
    /// Fixed-width private exponent (`d`) for legacy identity key records.
    pub fn private_exponent_bytes(&self) -> Zeroizing<Vec<u8>> {
        let bytes = self.d.to_bytes_be();
        let mut out = vec![0u8; self.size_bytes];
        if bytes.len() <= self.size_bytes {
            out[self.size_bytes - bytes.len()..].copy_from_slice(&bytes);
        }
        Zeroizing::new(out)
    }
    /// Build a private key from big-endian `n`, `e` and `d` bytes.
    ///
    /// CRTs (`p`, `q`) are not included, so the key can sign but cannot export
    /// PKCS#1/PKCS#8 DER until reconstructed via [`Self::from_pkcs1_der`].
    pub fn from_components(n: &[u8], e: &[u8], d: &[u8]) -> Result<Self, Error> {
        let n = BigUint::from_bytes_be(strip_positive(n)?);
        let e = BigUint::from_bytes_be(strip_positive(e)?);
        let d = BigUint::from_bytes_be(strip_positive(d)?);
        let bits = n.bits() as usize;
        if !(512..=MAX_RSA_BITS).contains(&bits) || e < BigUint::from(3u8) || !e.bit(0) {
            return Err(Error::UnsupportedKey);
        }
        if d < BigUint::from(2u8) || d >= n {
            return Err(Error::UnsupportedKey);
        }
        let size_bytes = n.to_bytes_be().len();
        Ok(Self {
            n,
            e,
            d,
            p: None,
            q: None,
            size_bytes,
        })
    }
    /// Parse a DER PKCS#1 `RSAPrivateKey` structure.
    ///
    /// Optional CRT parameters are validated to multiply back to the modulus;
    /// malformed numbers, trailing bytes and oversized input are rejected.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, Error> {
        if der.is_empty() || der.len() > MAX_DER_LEN {
            return Err(Error::Der);
        }
        let (tag, seq, rest) = tlv(der)?;
        if tag != 0x30 || !rest.is_empty() {
            return Err(Error::Der);
        }
        let (tag, version, rest) = tlv(seq)?;
        if tag != 0x02 || version != [0] && version != [1] {
            return Err(Error::Der);
        }
        let (tag, n, rest) = tlv(rest)?;
        if tag != 0x02 {
            return Err(Error::Der);
        }
        let (tag, e, rest) = tlv(rest)?;
        if tag != 0x02 {
            return Err(Error::Der);
        }
        let (tag, d, rest) = tlv(rest)?;
        if tag != 0x02 {
            return Err(Error::Der);
        }
        let mut key = Self::from_components(n, e, d)?;
        // Optional CRT parameters p, q, dP, dQ, qInv.
        if !rest.is_empty() {
            let (tag, p, rest) = tlv(rest)?;
            if tag != 0x02 {
                return Err(Error::Der);
            }
            let (tag, q, rest) = tlv(rest)?;
            if tag != 0x02 {
                return Err(Error::Der);
            }
            let mut tail = rest;
            for _ in 0..3 {
                let (tag, _, next) = tlv(tail)?;
                if tag != 0x02 {
                    return Err(Error::Der);
                }
                tail = next;
            }
            if !tail.is_empty() {
                return Err(Error::Der);
            }
            let p = BigUint::from_bytes_be(strip_positive_or_unbounded(p)?);
            let q = BigUint::from_bytes_be(strip_positive_or_unbounded(q)?);
            if &p * &q == key.n {
                key.p = Some(p);
                key.q = Some(q);
            } else {
                return Err(Error::Der);
            }
        }
        Ok(key)
    }
    /// Parse a DER PKCS#8 `PrivateKeyInfo` structure containing a PKCS#1 RSA key.
    ///
    /// The algorithm OID must be `rsaEncryption`; version 1/attributes are not
    /// supported.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        if der.is_empty() || der.len() > MAX_DER_LEN {
            return Err(Error::Der);
        }
        let (tag, seq, rest) = tlv(der)?;
        if tag != 0x30 || !rest.is_empty() {
            return Err(Error::Der);
        }
        let (tag, version, rest) = tlv(seq)?;
        if tag != 0x02 || version != [0] {
            return Err(Error::Der);
        }
        let (tag, alg, rest) = tlv(rest)?;
        if tag != 0x30 {
            return Err(Error::Der);
        }
        let (tag, oid, alg_tail) = tlv(alg)?;
        if tag != 0x06 || oid != [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01] {
            return Err(Error::UnsupportedKey);
        }
        // NULL parameters are optional.
        if !alg_tail.is_empty() {
            let (tag, value, tail) = tlv(alg_tail)?;
            if tag != 0x05 || !value.is_empty() || !tail.is_empty() {
                return Err(Error::Der);
            }
        }
        let (tag, private, rest) = tlv(rest)?;
        if tag != 0x04 || !rest.is_empty() {
            return Err(Error::Der);
        }
        Self::from_pkcs1_der(private)
    }
    /// Export the key as DER PKCS#1 `RSAPrivateKey`.
    ///
    /// Requires prime factors `p` and `q` (present for generated and
    /// PKCS#1-imported keys); keys built only from `n`/`e`/`d` return
    /// [`Error::Der`].
    pub fn to_pkcs1_der(&self) -> Result<Vec<u8>, Error> {
        let (p, q) = match (&self.p, &self.q) {
            (Some(p), Some(q)) => (p, q),
            _ => return Err(Error::Der),
        };
        let positive = |value: &BigUint| {
            let mut bytes = value.to_bytes_be();
            if bytes.first().is_some_and(|b| b & 0x80 != 0) {
                bytes.insert(0, 0);
            }
            bytes
        };
        let Some(dp) = mod_inverse_generic(&self.e, &(p - BigUint::from(1u8))) else {
            return Err(Error::UnsupportedKey);
        };
        let Some(dq) = mod_inverse_generic(&self.e, &(q - BigUint::from(1u8))) else {
            return Err(Error::UnsupportedKey);
        };
        let Some(qinv) = mod_inverse_generic(q, p) else {
            return Err(Error::UnsupportedKey);
        };
        let mut body = encode_der(0x02, &[0]);
        for value in [&self.n, &self.e, &self.d, p, q, &dp, &dq, &qinv] {
            body.extend_from_slice(&encode_der(0x02, &positive(value)));
        }
        Ok(encode_der(0x30, &body))
    }
    /// Export the key as DER PKCS#8 `PrivateKeyInfo` wrapping PKCS#1.
    pub fn to_pkcs8_der(&self) -> Result<Vec<u8>, Error> {
        let mut body = encode_der(0x02, &[0]);
        let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        let mut alg = encode_der(0x06, &oid);
        alg.extend_from_slice(&[0x05, 0x00]);
        body.extend_from_slice(&encode_der(0x30, &alg));
        body.extend_from_slice(&encode_der(0x04, &self.to_pkcs1_der()?));
        Ok(encode_der(0x30, &body))
    }
    /// Create a fixed-width RSASSA-PKCS1-v1_5 signature over `message`.
    ///
    /// The signature has `size_bytes()` bytes, matching the modulus width.
    /// Private exponentiation is not constant-time (documented legacy risk).
    pub fn sign_pkcs1v15(&self, hash: RsaHash, message: &[u8]) -> Result<Vec<u8>, Error> {
        let public = self.public_key();
        let mut em = public.pkcs1_encoded(hash, message);
        let value = BigUint::from_bytes_be(&em);
        if value >= self.n {
            return Err(Error::SignatureLength);
        }
        let signature = value.modpow(&self.d, &self.n).to_bytes_be();
        if signature.len() > self.size_bytes {
            return Err(Error::InvalidSignature);
        }
        let mut out = vec![0u8; self.size_bytes];
        out[self.size_bytes - signature.len()..].copy_from_slice(&signature);
        em.zeroize();
        Ok(out)
    }
    /// Generate a fresh two-prime RSA key with OS entropy and PKCS#1 support.
    pub fn generate(bits: usize) -> Result<Self, Error> {
        if !(512..=MAX_RSA_BITS).contains(&bits) || !bits.is_multiple_of(2) {
            return Err(Error::UnsupportedKey);
        }
        let e = BigUint::from(65537u32);
        let mut attempts = 0usize;
        loop {
            attempts += 1;
            if attempts > 64 {
                return Err(Error::UnsupportedKey);
            }
            let p = random_prime(bits / 2)?;
            let q = random_prime(bits / 2)?;
            if p == q {
                continue;
            }
            let n = &p * &q;
            if n.bits() as usize != bits {
                continue;
            }
            let phi = (&p - BigUint::from(1u8)) * (&q - BigUint::from(1u8));
            if gcd(&e, &phi) != BigUint::from(1u8) {
                continue;
            }
            let Some(d) = mod_inverse_generic(&e, &phi) else {
                continue;
            };
            let size_bytes = n.to_bytes_be().len();
            return Ok(Self {
                n,
                e,
                d,
                p: Some(p),
                q: Some(q),
                size_bytes,
            });
        }
    }
}

fn strip_positive_or_unbounded(bytes: &[u8]) -> Result<&[u8], Error> {
    let bytes = if bytes.first() == Some(&0) {
        &bytes[1..]
    } else {
        bytes
    };
    if bytes.is_empty() || bytes.len() > 1024 {
        return Err(Error::Der);
    }
    Ok(bytes)
}

fn gcd(a: &BigUint, b: &BigUint) -> BigUint {
    let mut a = a.clone();
    let mut b = b.clone();
    while b != BigUint::from(0u8) {
        let r = a % &b;
        a = b;
        b = r;
    }
    a
}

fn mod_inverse_generic(value: &BigUint, modulus: &BigUint) -> Option<BigUint> {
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

fn random_prime(bits: usize) -> Result<BigUint, Error> {
    let bytes_len = bits.div_ceil(8);
    let small_primes: [u32; 16] = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59];
    for _ in 0..4096 {
        let mut bytes = vec![0u8; bytes_len];
        crate::modern::rng::fill_random(&mut bytes).map_err(|_| Error::UnsupportedKey)?;
        let excess = bytes_len * 8 - bits;
        if excess > 0 {
            bytes[0] &= 0xff >> excess;
        }
        bytes[0] |= 0x80u8 >> excess;
        let last = bytes.len() - 1;
        bytes[last] |= 1;
        let candidate = BigUint::from_bytes_be(&bytes);
        if small_primes
            .iter()
            .any(|p| &candidate % BigUint::from(*p) == BigUint::from(0u8))
        {
            continue;
        }
        if is_probable_prime(&candidate) {
            return Ok(candidate);
        }
    }
    Err(Error::UnsupportedKey)
}

fn is_probable_prime(n: &BigUint) -> bool {
    let one = BigUint::from(1u8);
    let two = BigUint::from(2u8);
    if n < &two {
        return false;
    }
    if n == &two {
        return true;
    }
    if !n.bit(0) {
        return false;
    }
    let n_minus_1 = n - &one;
    let mut d = n_minus_1.clone();
    let mut s = 0u32;
    while !d.bit(0) {
        d >>= 1u32;
        s += 1;
    }
    let bases: [u32; 16] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53];
    'outer: for base in bases {
        let a = BigUint::from(base);
        if a >= *n {
            continue;
        }
        let mut x = a.modpow(&d, n);
        if x == one || x == n_minus_1 {
            continue;
        }
        for _ in 1..s {
            x = (&x * &x) % n;
            if x == n_minus_1 {
                continue 'outer;
            }
            if x == one {
                return false;
            }
        }
        return false;
    }
    true
}
