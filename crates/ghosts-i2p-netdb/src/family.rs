//! Router-family certificates and membership claims (M55).
//!
//! Family certificates are X.509 PEM files whose issuer CN starts with a family
//! name before `.family`, holding a NIST P-256 public key, matching i2pd's
//! `Family.cpp` certificate directory layout (`<certsdir>/family/*.crt`).
//! A router claims membership with `family=<name>` and
//! `family.sig=<I2P-Base64(raw r||s)>` signing `lowercase(family) || ident_hash`
//! with ECDSA P-256/SHA-256. Unknown family certificates do not grant
//! membership; signatures for known families that fail verification are
//! rejected by the caller.
use crate::reseed::pem_der_blocks;
use ghosts_i2p_core::{
    encoding::{Limits, base64_decode, base64_encode, base64_encoded_len},
    family::normalize_name,
    wire::RouterHash,
};
use ghosts_i2p_crypto::ecdsa::{P256PrivateKey, P256PublicKey, p256_public_key_from_spki};
use ghosts_i2p_protocol::router_info::RouterInfo;
use std::{collections::BTreeMap, path::Path};

pub const MAX_FAMILY_CERTIFICATES: usize = 128;
pub const MAX_FAMILY_CERT_BYTES: usize = 64 * 1024;
const MAX_DER_LEN: usize = 16 * 1024;
const ECDSA_WITH_SHA256_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const EC_PUBLIC_KEY_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const P256_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FamilyError {
    InvalidName,
    Certificate,
    Der,
    Duplicate,
    Limit,
    Pem,
    Signature,
    Key,
    Io,
}
impl std::fmt::Display for FamilyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "router family: {self:?}")
    }
}
impl std::error::Error for FamilyError {}

/// Local family signing key loaded from `<datadir>/family/<name>.key`.
pub struct FamilySigner {
    key: P256PrivateKey,
}
impl std::fmt::Debug for FamilySigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FamilySigner(..)")
    }
}
impl FamilySigner {
    pub fn generate() -> Result<Self, FamilyError> {
        Ok(Self {
            key: P256PrivateKey::generate().map_err(|_| FamilyError::Key)?,
        })
    }
    pub fn from_scalar_bytes(bytes: &[u8]) -> Result<Self, FamilyError> {
        Ok(Self {
            key: P256PrivateKey::from_scalar_bytes(bytes).map_err(|_| FamilyError::Key)?,
        })
    }
    pub fn from_sec1_der(der: &[u8]) -> Result<Self, FamilyError> {
        Ok(Self {
            key: P256PrivateKey::from_sec1_der(der).map_err(|_| FamilyError::Key)?,
        })
    }
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, FamilyError> {
        Ok(Self {
            key: P256PrivateKey::from_pkcs8_der(der).map_err(|_| FamilyError::Key)?,
        })
    }
    pub fn from_pem(pem: &str) -> Result<Self, FamilyError> {
        if let Ok(blocks) = pem_der_blocks(pem, "EC PRIVATE KEY") {
            let block = blocks.first().ok_or(FamilyError::Pem)?;
            return Self::from_sec1_der(block);
        }
        if let Ok(blocks) = pem_der_blocks(pem, "PRIVATE KEY") {
            let block = blocks.first().ok_or(FamilyError::Pem)?;
            return Self::from_pkcs8_der(block);
        }
        Err(FamilyError::Pem)
    }
    pub fn public_key(&self) -> [u8; 65] {
        self.key.public_key_sec1()
    }
    /// SEC1 `EC PRIVATE KEY` PEM. Callers handling the returned string should
    /// wipe it after writing to a private file.
    pub fn to_pem(&self) -> String {
        let der = self.key.to_sec1_der();
        let encoded = standard_base64(&der);
        let mut out = String::from("-----BEGIN EC PRIVATE KEY-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).expect("ASCII base64"));
            out.push('\n');
        }
        out.push_str("-----END EC PRIVATE KEY-----\n");
        out
    }
    /// Create a minimal self-signed X.509 v3 family certificate PEM for this
    /// key. Validity is supplied as Unix seconds.
    pub fn create_certificate_pem(
        &self,
        family: &str,
        not_before: u64,
        not_after: u64,
    ) -> Result<String, FamilyError> {
        if not_after <= not_before {
            return Err(FamilyError::Certificate);
        }
        let family = normalize_name(family).map_err(|_| FamilyError::InvalidName)?;
        let common_name = format!("{family}.family.i2p.net");
        let name = x509_name(&common_name)?;
        let validity = der_build(
            0x30,
            &[x509_time(not_before)?, x509_time(not_after)?].concat(),
        );
        let algorithm = der_build(0x30, &der_build(0x06, ECDSA_WITH_SHA256_OID));
        let public = self.key.public_key_sec1();
        let mut point = vec![0u8; 1 + public.len()];
        point[0] = 0;
        point[1..].copy_from_slice(&public);
        let spki_algorithm = der_build(
            0x30,
            &[
                der_build(0x06, EC_PUBLIC_KEY_OID),
                der_build(0x06, P256_OID),
            ]
            .concat(),
        );
        let spki = der_build(0x30, &[spki_algorithm, der_build(0x03, &point)].concat());
        let version = der_build(0xa0, &der_build(0x02, &[2]));
        let serial = der_build(0x02, &[1]);
        let tbs = der_build(
            0x30,
            &[
                version,
                serial,
                algorithm.clone(),
                name.clone(),
                validity,
                name,
                spki,
            ]
            .concat(),
        );
        let signature = self.sign_der(&tbs)?;
        let mut signature_bits = vec![0u8];
        signature_bits.extend_from_slice(&signature);
        let certificate = der_build(
            0x30,
            &[tbs, algorithm, der_build(0x03, &signature_bits)].concat(),
        );
        let encoded = standard_base64(&certificate);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).expect("ASCII base64"));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        Ok(pem)
    }
    fn sign_der(&self, message: &[u8]) -> Result<Vec<u8>, FamilyError> {
        self.key
            .sign_sha256_der(message)
            .map_err(|_| FamilyError::Signature)
    }
    /// Sign the i2pd family membership claim: lowercase family name followed by
    /// the router identity hash, returned as canonical I2P Base64.
    pub fn sign_claim(
        &self,
        family: &str,
        identity_hash: &RouterHash,
    ) -> Result<String, FamilyError> {
        let family = normalize_name(family).map_err(|_| FamilyError::InvalidName)?;
        let message = claim_message(&family, identity_hash.as_bytes());
        let raw = self
            .key
            .sign_sha256_raw(&message)
            .map_err(|_| FamilyError::Signature)?;
        encode_i2p_base64(&raw)
    }
}

fn claim_message(family: &str, identity_hash: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(family.len() + identity_hash.len());
    message.extend_from_slice(family.as_bytes());
    message.extend_from_slice(identity_hash);
    message
}

fn encode_i2p_base64(bytes: &[u8]) -> Result<String, FamilyError> {
    let len = base64_encoded_len(bytes.len()).map_err(|_| FamilyError::Limit)?;
    let mut out = vec![0u8; len];
    let written = base64_encode(
        bytes,
        &mut out,
        Limits {
            input: bytes.len(),
            output: len,
        },
    )
    .map_err(|_| FamilyError::Limit)?;
    String::from_utf8(out[..written].to_vec()).map_err(|_| FamilyError::Limit)
}

/// Loaded trusted family certificates indexed by canonical lowercase family
/// name.
#[derive(Clone, Default)]
pub struct FamilyCertificates {
    certificates: BTreeMap<String, P256PublicKey>,
}
impl std::fmt::Debug for FamilyCertificates {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FamilyCertificates")
            .field("count", &self.certificates.len())
            .finish()
    }
}
impl FamilyCertificates {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.certificates.len()
    }
    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty()
    }
    pub fn contains(&self, family: &str) -> bool {
        normalize_name(family)
            .ok()
            .is_some_and(|name| self.certificates.contains_key(&name))
    }
    pub fn families(&self) -> impl Iterator<Item = &str> {
        self.certificates.keys().map(String::as_str)
    }
    pub fn public_key_matches(&self, family: &str, public_key: &[u8; 65]) -> bool {
        normalize_name(family)
            .ok()
            .and_then(|name| self.certificates.get(&name))
            .is_some_and(|key| key.as_bytes() == public_key)
    }
    pub fn add_pem_certificate(&mut self, pem: &str) -> Result<String, FamilyError> {
        if pem.len() > MAX_FAMILY_CERT_BYTES * 2 {
            return Err(FamilyError::Limit);
        }
        let blocks = pem_der_blocks(pem, "CERTIFICATE").map_err(|_| FamilyError::Pem)?;
        let der = blocks.first().ok_or(FamilyError::Pem)?;
        self.add_der_certificate(der)
    }
    pub fn add_der_certificate(&mut self, der: &[u8]) -> Result<String, FamilyError> {
        if self.certificates.len() >= MAX_FAMILY_CERTIFICATES {
            return Err(FamilyError::Limit);
        }
        let (family, key) = parse_family_certificate(der)?;
        if self.certificates.contains_key(&family) {
            return Err(FamilyError::Duplicate);
        }
        self.certificates.insert(family.clone(), key);
        Ok(family)
    }
    /// Load `<certs_root>/family/*.crt`; a missing directory yields an empty
    /// store, while malformed `.crt` files fail closed.
    pub fn load_directory(certs_root: &Path) -> Result<Self, FamilyError> {
        let dir = certs_root.join("family");
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::new());
            }
            Err(_) => return Err(FamilyError::Io),
        };
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| FamilyError::Io)?;
            let path = entry.path();
            if path.extension().and_then(|value| value.to_str()) == Some("crt") {
                if paths.len() >= MAX_FAMILY_CERTIFICATES {
                    return Err(FamilyError::Limit);
                }
                paths.push(path);
            }
        }
        paths.sort();
        let mut certificates = Self::new();
        for path in paths {
            let metadata = std::fs::metadata(&path).map_err(|_| FamilyError::Io)?;
            if metadata.len() > MAX_FAMILY_CERT_BYTES as u64 {
                return Err(FamilyError::Limit);
            }
            let pem = std::fs::read_to_string(&path).map_err(|_| FamilyError::Pem)?;
            certificates.add_pem_certificate(&pem)?;
        }
        Ok(certificates)
    }
    /// Verify an optional RouterInfo family claim.
    ///
    /// - Absent/partial claim: `Ok(None)` (no membership).
    /// - Claim naming a family with no loaded certificate: `Ok(None)`; unknown
    ///   claims never grant membership.
    /// - Known family with malformed/wrong signature or invalid name:
    ///   `Err(Signature)`.
    /// - Valid signature: `Ok(Some(canonical_family))`.
    pub fn verify_router(&self, info: &RouterInfo<'_>) -> Result<Option<String>, FamilyError> {
        let Some(claim) = info.family() else {
            return Ok(None);
        };
        let Some(signature) = info.family_signature() else {
            return Ok(None);
        };
        let family = normalize_name(claim).map_err(|_| FamilyError::Signature)?;
        let Some(public_key) = self.certificates.get(&family) else {
            return Ok(None);
        };
        if signature.len() > 128 {
            return Err(FamilyError::Signature);
        }
        let mut raw = [0u8; 64];
        let written = base64_decode(
            signature.as_bytes(),
            &mut raw,
            Limits {
                input: 128,
                output: 64,
            },
        )
        .map_err(|_| FamilyError::Signature)?;
        if written != 64 {
            return Err(FamilyError::Signature);
        }
        let message = claim_message(&family, info.identity().ident_hash().as_bytes());
        if !public_key.verify_sha256_raw(&message, &raw) {
            return Err(FamilyError::Signature);
        }
        Ok(Some(family))
    }
}

fn parse_family_certificate(der: &[u8]) -> Result<(String, P256PublicKey), FamilyError> {
    if der.len() > MAX_DER_LEN {
        return Err(FamilyError::Limit);
    }
    let (tag, cert, rest) = der_tlv(der).ok_or(FamilyError::Der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(FamilyError::Der);
    }
    let (tag, tbs, rest) = der_tlv(cert).ok_or(FamilyError::Der)?;
    if tag != 0x30 {
        return Err(FamilyError::Der);
    }
    // Require signatureAlgorithm SEQUENCE and signatureValue BIT STRING after TBS.
    let (tag, _, rest) = der_tlv(rest).ok_or(FamilyError::Der)?;
    if tag != 0x30 {
        return Err(FamilyError::Der);
    }
    let (tag, signature, rest) = der_tlv(rest).ok_or(FamilyError::Der)?;
    if tag != 0x03 || !rest.is_empty() || signature.first() != Some(&0) {
        return Err(FamilyError::Der);
    }
    let mut rest = tbs;
    let (tag, _, next) = der_tlv(rest).ok_or(FamilyError::Der)?;
    if tag == 0xa0 {
        rest = next;
    }
    // serialNumber INTEGER, signature AlgorithmIdentifier SEQUENCE.
    let (tag, _, next) = der_tlv(rest).ok_or(FamilyError::Der)?;
    if tag != 0x02 {
        return Err(FamilyError::Der);
    }
    rest = next;
    let (tag, _, next) = der_tlv(rest).ok_or(FamilyError::Der)?;
    if tag != 0x30 {
        return Err(FamilyError::Der);
    }
    rest = next;
    let (tag, issuer, next) = der_tlv(rest).ok_or(FamilyError::Der)?;
    if tag != 0x30 {
        return Err(FamilyError::Der);
    }
    let common_name = issuer_common_name(issuer).ok_or(FamilyError::Certificate)?;
    rest = next;
    for _ in 0..2 {
        let (tag, _, next) = der_tlv(rest).ok_or(FamilyError::Der)?;
        if tag != 0x30 {
            return Err(FamilyError::Der);
        }
        rest = next;
    }
    let (tag, spki, _) = der_tlv(rest).ok_or(FamilyError::Der)?;
    if tag != 0x30 {
        return Err(FamilyError::Der);
    }
    let (family_raw, _) = common_name
        .split_once(".family")
        .ok_or(FamilyError::Certificate)?;
    let family = normalize_name(family_raw).map_err(|_| FamilyError::Certificate)?;
    let key =
        p256_public_key_from_spki(&der_build(0x30, spki)).map_err(|_| FamilyError::Certificate)?;
    Ok((family, key))
}

fn issuer_common_name(name: &[u8]) -> Option<String> {
    let mut rest = name;
    while !rest.is_empty() {
        let (tag, set, next) = der_tlv(rest)?;
        if tag != 0x31 {
            return None;
        }
        rest = next;
        let mut atvs = set;
        while !atvs.is_empty() {
            let (tag, atv, next) = der_tlv(atvs)?;
            if tag != 0x30 {
                return None;
            }
            atvs = next;
            let (tag, oid, after_oid) = der_tlv(atv)?;
            if tag != 0x06 {
                return None;
            }
            let (tag, value, end) = der_tlv(after_oid)?;
            if !end.is_empty() {
                return None;
            }
            if oid == [0x55, 0x04, 0x03] {
                if value.is_empty() || value.len() > 255 {
                    return None;
                }
                let text = match tag {
                    0x0c | 0x13 | 0x16 => std::str::from_utf8(value).ok()?,
                    _ => return None,
                };
                if text.contains('\0') || text.chars().any(char::is_control) {
                    return None;
                }
                return Some(text.to_owned());
            }
        }
    }
    None
}

fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 || input[0] & 0x1f == 0x1f {
        return None;
    }
    let tag = input[0];
    let first = input[1];
    let (len, offset) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for byte in &input[2..2 + count] {
            len = len.checked_mul(256)?.checked_add(usize::from(*byte))?;
        }
        (len, 2 + count)
    };
    let end = offset.checked_add(len)?;
    input.get(..end)?;
    Some((tag, &input[offset..end], &input[end..]))
}

fn der_build(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    encode_der_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn encode_der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    let count = bytes.len() - start;
    out.push(0x80 | count as u8);
    out.extend_from_slice(&bytes[start..]);
}

fn x509_name(common_name: &str) -> Result<Vec<u8>, FamilyError> {
    if common_name.len() > 255 {
        return Err(FamilyError::Certificate);
    }
    let atv = der_build(
        0x30,
        &[
            der_build(0x06, &[0x55, 0x04, 0x03]),
            der_build(0x0c, common_name.as_bytes()),
        ]
        .concat(),
    );
    let rdn = der_build(0x31, &atv);
    Ok(der_build(0x30, &rdn))
}

fn x509_time(seconds: u64) -> Result<Vec<u8>, FamilyError> {
    if seconds > 253_402_300_799 {
        return Err(FamilyError::Certificate);
    }
    let days = (seconds / 86_400) as i64;
    let time = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    let hour = time / 3600;
    let minute = (time % 3600) / 60;
    let second = time % 60;
    if (1950..=2049).contains(&year) {
        let text = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        );
        Ok(der_build(0x17, text.as_bytes()))
    } else {
        let text = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_build(0x18, text.as_bytes()))
    }
}

/// Convert Unix days to civil UTC date (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u64, u64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (if month <= 2 { y + 1 } else { y }, month, day)
}

fn standard_base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        out.push(ALPHABET[usize::from(b[0] >> 2)] as char);
        out.push(ALPHABET[usize::from(((b[0] & 0x03) << 4) | (b[1] >> 4))] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[usize::from(((b[1] & 0x0f) << 2) | (b[2] >> 6))] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[usize::from(b[2] & 0x3f)] as char);
        } else {
            out.push('=');
        }
    }
    out
}
