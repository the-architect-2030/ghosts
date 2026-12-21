//! I2P identity and certificate container (M16, slice 1/2).
//!
//! An identity is a fixed 387-byte "standard" identity:
//!
//! | Offset | Length | Field |
//! | --- | --- | --- |
//! | 0 | 256 | encryption public key |
//! | 256 | 128 | signing public key (right-aligned, zero/random padded) |
//! | 384 | 1 | certificate type |
//! | 385 | 2 | certificate length (big-endian), the *extended* length |
//!
//! When the certificate type is [`CERTIFICATE_TYPE_KEY`] the extended bytes are a
//! big-endian `signingKeyType` followed by a big-endian `cryptoKeyType`, then any
//! excess signing-key bytes (for example the extra 4 bytes of P-521). The
//! identity hash is `SHA-256` of the full serialized identity
//! (`387 + extended length`).
//!
//! Reference: pinned `libi2pd/Identity.h`/`Identity.cpp`. Signing public-key and
//! signature lengths follow the verifier table in `libi2pd/Signature.h`
//! (`DSA_PUBLIC_KEY_LENGTH`/`DSA_SIGNATURE_LENGTH`, `ECDSAP{256,384,521}_KEY_LENGTH`,
//! `EDDSA25519_*`).
//!
//! # Verification and key types
//!
//! [`IdentityEx::verify`] dispatches every implemented signing type to its
//! pure-Rust verifier: DSA-SHA1, ECDSA P-256/P-384/P-521, RSA PKCS#1 v1.5
//! types 4–6 (project-defined compatibility representation), Ed25519/ph,
//! RedDSA and GOST R 34.10 CryptoPro-A/TC26-A-512. Unknown signing key types
//! fail closed with [`IdentityError::UnsupportedSigningKeyType`] instead of
//! silently returning `false`. The key-type enums preserve unknown wire values
//! so records can round-trip losslessly for diagnostics.
//!
//! Encryption/crypto key types cover legacy ElGamal, ECIES-P256, modern
//! ECIES-X25519-AEAD and M67 hybrid X25519 + ML-KEM-512/768/1024 variants.

mod legacy;
mod offline;
mod private_keys;
pub use legacy::{LegacyKeysError, LegacyPrivateKeys};
pub use offline::{
    B33OfflineKeys, MAX_B33_OFFLINE_ENTRIES, MAX_B33_OFFLINE_KEYS_LEN,
    OFFLINE_SIGNATURE_HEADER_LEN, OfflineError, OfflineSigningMaterial, select_b33_offline_key,
};
pub use private_keys::{KeyRole, PrivateKeys, PrivateKeysError};

use core::fmt;

use ghosts_i2p_core::encoding::{self, Limits};
use ghosts_i2p_core::wire::Hash32;
use ghosts_i2p_crypto::modern::ed25519::Ed25519Public;
use ghosts_i2p_crypto::modern::reddsa::RedDsaPublic;

/// Size of the fixed standard identity, in bytes.
pub const DEFAULT_IDENTITY_SIZE: usize = 387;
/// Maximum inline extended buffer before heap indirection (reference detail).
pub const MAX_EXTENDED_BUFFER_SIZE: usize = 8;
/// Length of an identity hash.
pub const IDENTITY_HASH_LEN: usize = 32;

/// Certificate type: no certificate.
pub const CERTIFICATE_TYPE_NULL: u8 = 0;
/// Certificate type: HashCash proof of work.
pub const CERTIFICATE_TYPE_HASHCASH: u8 = 1;
/// Certificate type: hidden destination.
pub const CERTIFICATE_TYPE_HIDDEN: u8 = 2;
/// Certificate type: signed by another identity.
pub const CERTIFICATE_TYPE_SIGNED: u8 = 3;
/// Certificate type: multiple certificates.
pub const CERTIFICATE_TYPE_MULTIPLE: u8 = 4;
/// Certificate type: extended key types.
pub const CERTIFICATE_TYPE_KEY: u8 = 5;

/// Crypto key type: ElGamal (legacy default).
pub const CRYPTO_KEY_TYPE_ELGAMAL: u16 = 0;
/// Crypto key type: ECIES P-256 with AES-256-CBC.
pub const CRYPTO_KEY_TYPE_ECIES_P256_SHA256_AES256CBC: u16 = 1;
/// Crypto key type: ECIES X25519 + AEAD ratchet (modern default).
pub const CRYPTO_KEY_TYPE_ECIES_X25519_AEAD: u16 = 4;

/// Identity or signature container failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    /// Fewer than 387 bytes were supplied.
    TruncatedIdentity,
    /// The certificate length exceeds the supplied buffer.
    ExtendedLengthExceeded,
    /// A `KEY` certificate is shorter than its required 2-byte signing type.
    MissingSigningKeyType,
    /// A `KEY` certificate is shorter than its required 4-byte type header.
    MissingCryptoKeyType,
    /// A `KEY` certificate does not carry enough excess bytes for the key length.
    MissingExtendedKeyMaterial,
    /// The signing-key length is unknown/unusable for this signing type.
    UnknownSigningKeyLength(u16),
    /// The signature length is unknown for this signing type.
    UnknownSignatureLength(u16),
    /// The signing type is unknown or has no implemented verifier.
    UnsupportedSigningKeyType(u16),
    /// The embedded signing public key is malformed for its signing type.
    InvalidSigningPublicKey,
    /// The supplied signature length does not match the signing type.
    SignatureLength {
        /// Required raw signature length for the identity's signing key type.
        expected: usize,
        /// Length of the signature slice that was supplied.
        actual: usize,
    },
    /// Base64 input or output was invalid.
    Encoding,
    /// The Base64 output buffer arithmetic overflowed the policy limit.
    OutputTooLarge,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedIdentity => f.write_str("identity shorter than 387 bytes"),
            Self::ExtendedLengthExceeded => f.write_str("certificate length exceeds buffer"),
            Self::MissingSigningKeyType => f.write_str("key certificate missing signing type"),
            Self::MissingCryptoKeyType => f.write_str("key certificate missing crypto type"),
            Self::MissingExtendedKeyMaterial => f.write_str("key certificate missing excess key"),
            Self::UnknownSigningKeyLength(t) => {
                write!(f, "unknown signing key length for type {t}")
            }
            Self::UnknownSignatureLength(t) => write!(f, "unknown signature length for type {t}"),
            Self::UnsupportedSigningKeyType(t) => {
                write!(f, "signing type {t} has no approved verifier")
            }
            Self::InvalidSigningPublicKey => f.write_str("invalid signing public key"),
            Self::SignatureLength { expected, actual } => {
                write!(f, "expected {expected}-byte signature, got {actual}")
            }
            Self::Encoding => f.write_str("invalid identity base64"),
            Self::OutputTooLarge => f.write_str("identity encoding exceeds policy limit"),
        }
    }
}

impl std::error::Error for IdentityError {}

/// A signing key type (`SigningKeyType`), preserving unknown values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningKeyType {
    /// DSA with SHA-1 (legacy default).
    DsaSha1,
    /// ECDSA with SHA-256 over P-256.
    EcdsaSha256P256,
    /// ECDSA with SHA-384 over P-384.
    EcdsaSha384P384,
    /// ECDSA with SHA-512 over P-521.
    EcdsaSha512P521,
    /// RSA with SHA-256, 2048-bit key.
    RsaSha256_2048,
    /// RSA with SHA-384, 3072-bit key.
    RsaSha384_3072,
    /// RSA with SHA-512, 4096-bit key.
    RsaSha512_4096,
    /// Ed25519 (pure).
    EdDsaSha512Ed25519,
    /// Ed25519ph (SHA-512 prehashed).
    EdDsaSha512Ed25519Ph,
    /// GOST R 34.10-2012 CryptoPro-A with Streebog-256.
    GostR3410CryptoProA,
    /// GOST R 34.10-2012 TC26-A-512 with Streebog-512.
    GostR3410Tc26A512,
    /// RedDSA over Ed25519 (LeaseSet2 only).
    RedDsaSha512Ed25519,
    /// Any other value.
    Unknown(u16),
}

impl SigningKeyType {
    /// Decodes the raw wire value.
    #[must_use]
    pub const fn from_u16(value: u16) -> Self {
        match value {
            0 => Self::DsaSha1,
            1 => Self::EcdsaSha256P256,
            2 => Self::EcdsaSha384P384,
            3 => Self::EcdsaSha512P521,
            4 => Self::RsaSha256_2048,
            5 => Self::RsaSha384_3072,
            6 => Self::RsaSha512_4096,
            7 => Self::EdDsaSha512Ed25519,
            8 => Self::EdDsaSha512Ed25519Ph,
            9 => Self::GostR3410CryptoProA,
            10 => Self::GostR3410Tc26A512,
            11 => Self::RedDsaSha512Ed25519,
            other => Self::Unknown(other),
        }
    }

    /// Encodes the raw wire value.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::DsaSha1 => 0,
            Self::EcdsaSha256P256 => 1,
            Self::EcdsaSha384P384 => 2,
            Self::EcdsaSha512P521 => 3,
            Self::RsaSha256_2048 => 4,
            Self::RsaSha384_3072 => 5,
            Self::RsaSha512_4096 => 6,
            Self::EdDsaSha512Ed25519 => 7,
            Self::EdDsaSha512Ed25519Ph => 8,
            Self::GostR3410CryptoProA => 9,
            Self::GostR3410Tc26A512 => 10,
            Self::RedDsaSha512Ed25519 => 11,
            Self::Unknown(value) => value,
        }
    }

    /// Signing public-key length.
    ///
    /// Legacy DSA (`128`), NIST ECDSA (`64/96/132`), RSA modulus bytes
    /// (`256/384/512`, raw big-endian modulus with public exponent 65537),
    /// Ed25519/RedDSA (`32`), and GOST (`64/128`) are supported by this
    /// pure-Rust implementation.
    #[must_use]
    pub const fn public_key_len(self) -> Option<usize> {
        match self {
            Self::DsaSha1 => Some(128),
            Self::EcdsaSha256P256 => Some(64),
            Self::EcdsaSha384P384 => Some(96),
            Self::EcdsaSha512P521 => Some(132),
            Self::RsaSha256_2048 => Some(256),
            Self::RsaSha384_3072 => Some(384),
            Self::RsaSha512_4096 => Some(512),
            Self::EdDsaSha512Ed25519 | Self::EdDsaSha512Ed25519Ph | Self::RedDsaSha512Ed25519 => {
                Some(32)
            }
            Self::GostR3410CryptoProA => Some(64),
            Self::GostR3410Tc26A512 => Some(128),
            Self::Unknown(_) => None,
        }
    }

    /// Raw signature length for the signing type.
    #[must_use]
    pub const fn signature_len(self) -> Option<usize> {
        match self {
            Self::DsaSha1 => Some(40),
            Self::EcdsaSha256P256 => Some(64),
            Self::EcdsaSha384P384 => Some(96),
            Self::EcdsaSha512P521 => Some(132),
            Self::RsaSha256_2048 => Some(256),
            Self::RsaSha384_3072 => Some(384),
            Self::RsaSha512_4096 => Some(512),
            Self::EdDsaSha512Ed25519 | Self::EdDsaSha512Ed25519Ph | Self::RedDsaSha512Ed25519 => {
                Some(64)
            }
            Self::GostR3410CryptoProA => Some(64),
            Self::GostR3410Tc26A512 => Some(128),
            Self::Unknown(_) => None,
        }
    }

    /// Whether signatures of this type can be verified by the built-in
    /// pure-Rust implementation. Unknown wire values remain fail-closed.
    #[must_use]
    pub const fn has_approved_verifier(self) -> bool {
        matches!(
            self,
            Self::DsaSha1
                | Self::EcdsaSha256P256
                | Self::EcdsaSha384P384
                | Self::EcdsaSha512P521
                | Self::RsaSha256_2048
                | Self::RsaSha384_3072
                | Self::RsaSha512_4096
                | Self::EdDsaSha512Ed25519
                | Self::EdDsaSha512Ed25519Ph
                | Self::GostR3410CryptoProA
                | Self::GostR3410Tc26A512
                | Self::RedDsaSha512Ed25519
        )
    }
}

/// A crypto key type (`CryptoKeyType`), preserving unknown values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoKeyType {
    /// ElGamal (legacy default).
    ElGamal,
    /// ECIES P-256 with AES-256-CBC.
    EciesP256Sha256Aes256Cbc,
    /// ECIES X25519 + AEAD ratchet.
    EciesX25519Aead,
    /// Hybrid ECIES X25519 + ML-KEM-512 AEAD ratchet.
    EciesMlKem512X25519Aead,
    /// Hybrid ECIES X25519 + ML-KEM-768 AEAD ratchet.
    EciesMlKem768X25519Aead,
    /// Hybrid ECIES X25519 + ML-KEM-1024 AEAD ratchet.
    EciesMlKem1024X25519Aead,
    /// Any other value.
    Unknown(u16),
}

impl CryptoKeyType {
    /// Decodes the raw wire value.
    #[must_use]
    pub const fn from_u16(value: u16) -> Self {
        match value {
            0 => Self::ElGamal,
            1 => Self::EciesP256Sha256Aes256Cbc,
            4 => Self::EciesX25519Aead,
            5 => Self::EciesMlKem512X25519Aead,
            6 => Self::EciesMlKem768X25519Aead,
            7 => Self::EciesMlKem1024X25519Aead,
            other => Self::Unknown(other),
        }
    }

    /// Encodes the raw wire value.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::ElGamal => 0,
            Self::EciesP256Sha256Aes256Cbc => 1,
            Self::EciesX25519Aead => 4,
            Self::EciesMlKem512X25519Aead => 5,
            Self::EciesMlKem768X25519Aead => 6,
            Self::EciesMlKem1024X25519Aead => 7,
            Self::Unknown(value) => value,
        }
    }

    /// Whether the identity encryption slot starts with a 32-byte X25519
    /// static public key (standard or ML-KEM hybrid).
    #[must_use]
    pub const fn is_x25519_family(self) -> bool {
        matches!(
            self,
            Self::EciesX25519Aead
                | Self::EciesMlKem512X25519Aead
                | Self::EciesMlKem768X25519Aead
                | Self::EciesMlKem1024X25519Aead
        )
    }

    /// ML-KEM parameter variant for hybrid crypto key types.
    #[must_use]
    pub const fn ml_kem_variant(self) -> Option<ghosts_i2p_crypto::ml_kem::MlKemVariant> {
        match self {
            Self::EciesMlKem512X25519Aead => {
                Some(ghosts_i2p_crypto::ml_kem::MlKemVariant::MlKem512)
            }
            Self::EciesMlKem768X25519Aead => {
                Some(ghosts_i2p_crypto::ml_kem::MlKemVariant::MlKem768)
            }
            Self::EciesMlKem1024X25519Aead => {
                Some(ghosts_i2p_crypto::ml_kem::MlKemVariant::MlKem1024)
            }
            _ => None,
        }
    }

    /// Static encryption public-key bytes carried by this key type.
    #[must_use]
    pub const fn static_public_key_len(self) -> Option<usize> {
        match self {
            Self::ElGamal => Some(256),
            Self::EciesP256Sha256Aes256Cbc => Some(64),
            Self::EciesX25519Aead
            | Self::EciesMlKem512X25519Aead
            | Self::EciesMlKem768X25519Aead
            | Self::EciesMlKem1024X25519Aead => Some(32),
            Self::Unknown(_) => None,
        }
    }

    /// Private-key slot length in legacy and online identity key records.
    #[must_use]
    pub const fn private_key_len(self) -> Option<usize> {
        match self {
            Self::ElGamal | Self::EciesP256Sha256Aes256Cbc => Some(256),
            Self::EciesX25519Aead
            | Self::EciesMlKem512X25519Aead
            | Self::EciesMlKem768X25519Aead
            | Self::EciesMlKem1024X25519Aead => Some(32),
            Self::Unknown(_) => None,
        }
    }
}

/// The fixed 387-byte standard identity.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    bytes: [u8; DEFAULT_IDENTITY_SIZE],
}

impl Identity {
    /// Copies the first 387 bytes of `buffer`, or `None` if it is too short.
    #[must_use]
    pub fn from_bytes(buffer: &[u8]) -> Option<Self> {
        let bytes: [u8; DEFAULT_IDENTITY_SIZE] =
            buffer.get(..DEFAULT_IDENTITY_SIZE)?.try_into().ok()?;
        Some(Self { bytes })
    }

    /// The full 387 serialized bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; DEFAULT_IDENTITY_SIZE] {
        &self.bytes
    }

    /// The 256-byte encryption public key area.
    #[must_use]
    pub fn encryption_public_key(&self) -> &[u8; 256] {
        self.bytes[..256].try_into().expect("256-byte prefix")
    }

    /// The raw 128-byte signing key area (right-aligned key, zero/random padded).
    #[must_use]
    pub fn signing_key_area(&self) -> &[u8; 128] {
        self.bytes[256..384]
            .try_into()
            .expect("128-byte signing area")
    }

    /// The certificate type byte.
    #[must_use]
    pub fn certificate_type(&self) -> u8 {
        self.bytes[384]
    }

    /// The certificate length field (a big-endian `u16` extended length).
    #[must_use]
    pub fn certificate_length(&self) -> u16 {
        u16::from_be_bytes([self.bytes[385], self.bytes[386]])
    }

    /// The SHA-256 identity hash of the 387 standard bytes.
    #[must_use]
    pub fn hash(&self) -> Hash32 {
        let digest = ghosts_i2p_crypto::symmetric::hash::sha256(&self.bytes);
        Hash32::from_bytes(digest)
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("certificate_type", &self.certificate_type())
            .field("certificate_length", &self.certificate_length())
            .finish_non_exhaustive()
    }
}

/// A standard identity plus its extended key-type bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityEx {
    standard: Identity,
    extended: Vec<u8>,
    ident_hash: Hash32,
}

impl IdentityEx {
    /// Signed records require the type header and exact signing-key excess.
    /// Standalone container parsing remains lossless even for unknown layouts.
    pub(crate) fn has_valid_key_layout(&self) -> Result<bool, IdentityError> {
        if self.standard.certificate_type() != CERTIFICATE_TYPE_KEY {
            return Ok(true);
        }
        let kind = self.signing_key_type();
        let len = kind
            .public_key_len()
            .ok_or(IdentityError::UnknownSigningKeyLength(kind.as_u16()))?;
        Ok(self.extended.len() == 4 + len.saturating_sub(128))
    }

    /// Parses one identity starting at `buffer`, returning it and the bytes read.
    ///
    /// Fails on a short standard identity or an extended length that runs past the
    /// buffer, mirroring the reference `FromBuffer`.
    pub fn from_bytes(buffer: &[u8]) -> Result<(Self, usize), IdentityError> {
        let standard = Identity::from_bytes(buffer).ok_or(IdentityError::TruncatedIdentity)?;
        let extended_len = usize::from(standard.certificate_length());
        if extended_len == 0 {
            let ident_hash = standard.hash();
            return Ok((
                Self {
                    standard,
                    extended: Vec::new(),
                    ident_hash,
                },
                DEFAULT_IDENTITY_SIZE,
            ));
        }
        let full_len = DEFAULT_IDENTITY_SIZE + extended_len;
        let extended = buffer
            .get(DEFAULT_IDENTITY_SIZE..full_len)
            .ok_or(IdentityError::ExtendedLengthExceeded)?
            .to_vec();
        let ident_hash = hash_of(buffer.get(..full_len).expect("range checked above"));
        Ok((
            Self {
                standard,
                extended,
                ident_hash,
            },
            full_len,
        ))
    }

    /// Builds an extended identity around a standard identity, recomputing the
    /// hash. The extended bytes come from the certificate length the caller set.
    #[must_use]
    pub fn from_standard(standard: Identity, extended: Vec<u8>) -> Self {
        let mut full = Vec::with_capacity(DEFAULT_IDENTITY_SIZE + extended.len());
        full.extend_from_slice(&standard.bytes);
        full.extend_from_slice(&extended);
        let ident_hash = hash_of(&full);
        Self {
            standard,
            extended,
            ident_hash,
        }
    }

    /// Serializes the full identity (`387 + extended length` bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.full_len());
        out.extend_from_slice(&self.standard.bytes);
        out.extend_from_slice(&self.extended);
        out
    }

    /// Total serialized length.
    #[must_use]
    pub fn full_len(&self) -> usize {
        DEFAULT_IDENTITY_SIZE + self.extended.len()
    }

    /// The identity hash (SHA-256 of the full serialized identity).
    #[must_use]
    pub fn ident_hash(&self) -> &Hash32 {
        &self.ident_hash
    }

    /// The standard identity view.
    #[must_use]
    pub fn standard(&self) -> &Identity {
        &self.standard
    }

    /// The extended key-type bytes (empty when the certificate is not `KEY`).
    #[must_use]
    pub fn extended(&self) -> &[u8] {
        &self.extended
    }

    /// The signing key type, defaulting to DSA-SHA1 like the reference.
    #[must_use]
    pub fn signing_key_type(&self) -> SigningKeyType {
        if self.standard.certificate_type() == CERTIFICATE_TYPE_KEY && self.extended.len() >= 2 {
            SigningKeyType::from_u16(u16::from_be_bytes([self.extended[0], self.extended[1]]))
        } else {
            SigningKeyType::DsaSha1
        }
    }

    /// The crypto key type, defaulting to ElGamal like the reference.
    #[must_use]
    pub fn crypto_key_type(&self) -> CryptoKeyType {
        if self.standard.certificate_type() == CERTIFICATE_TYPE_KEY && self.extended.len() >= 4 {
            CryptoKeyType::from_u16(u16::from_be_bytes([self.extended[2], self.extended[3]]))
        } else {
            CryptoKeyType::ElGamal
        }
    }

    /// The signing public-key bytes, right-aligned in the standard area with any
    /// excess bytes appended from the extended buffer (P-521).
    pub fn signing_public_key(&self) -> Result<Vec<u8>, IdentityError> {
        let signing_type = self.signing_key_type();
        let key_len =
            signing_type
                .public_key_len()
                .ok_or(IdentityError::UnknownSigningKeyLength(
                    signing_type.as_u16(),
                ))?;
        if key_len > 128 && self.standard.certificate_type() != CERTIFICATE_TYPE_KEY {
            return Err(IdentityError::MissingSigningKeyType);
        }
        if key_len > 128 && self.extended.len() < 4 {
            return Err(IdentityError::MissingCryptoKeyType);
        }
        let excess = key_len.saturating_sub(128);
        if excess > 0 && self.extended.len() < 4 + excess {
            return Err(IdentityError::MissingExtendedKeyMaterial);
        }
        let area = self.standard.signing_key_area();
        if excess == 0 {
            Ok(area[128 - key_len..].to_vec())
        } else {
            let mut key = Vec::with_capacity(key_len);
            key.extend_from_slice(area);
            key.extend_from_slice(&self.extended[4..4 + excess]);
            Ok(key)
        }
    }

    /// The signature length for the signing type.
    pub fn signature_len(&self) -> Result<usize, IdentityError> {
        let signing_type = self.signing_key_type();
        signing_type
            .signature_len()
            .ok_or(IdentityError::UnknownSignatureLength(signing_type.as_u16()))
    }

    /// Verify `signature` over `message` using the identity's signing type.
    ///
    /// DSA-SHA1, NIST ECDSA P-256/P-384/P-521, RSA PKCS#1 v1.5 (raw modulus
    /// with e=65537), Ed25519/Ed25519ph, RedDSA and GOST signatures are
    /// verified by pure-Rust implementations. Unknown signing types fail closed
    /// with [`IdentityError::UnsupportedSigningKeyType`].
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<bool, IdentityError> {
        let signing_type = self.signing_key_type();
        if !signing_type.has_approved_verifier() {
            return Err(IdentityError::UnsupportedSigningKeyType(
                signing_type.as_u16(),
            ));
        }
        let expected = signing_type
            .signature_len()
            .ok_or(IdentityError::UnknownSignatureLength(signing_type.as_u16()))?;
        if signature.len() != expected {
            return Err(IdentityError::SignatureLength {
                expected,
                actual: signature.len(),
            });
        }
        let key = self.signing_public_key()?;
        Ok(match signing_type {
            SigningKeyType::DsaSha1 => ghosts_i2p_crypto::dsa::DsaPublicKey::from_bytes(&key)
                .map(|public| public.verify_sha1(message, signature))
                .map_err(|_| IdentityError::InvalidSigningPublicKey)?,
            SigningKeyType::EcdsaSha256P256 => ghosts_i2p_crypto::ecdsa::EcdsaPublicKey::from_raw(
                ghosts_i2p_crypto::ecdsa::Curve::P256,
                &key,
            )
            .map(|public| public.verify_raw(message, signature))
            .map_err(|_| IdentityError::InvalidSigningPublicKey)?,
            SigningKeyType::EcdsaSha384P384 => ghosts_i2p_crypto::ecdsa::EcdsaPublicKey::from_raw(
                ghosts_i2p_crypto::ecdsa::Curve::P384,
                &key,
            )
            .map(|public| public.verify_raw(message, signature))
            .map_err(|_| IdentityError::InvalidSigningPublicKey)?,
            SigningKeyType::EcdsaSha512P521 => ghosts_i2p_crypto::ecdsa::EcdsaPublicKey::from_raw(
                ghosts_i2p_crypto::ecdsa::Curve::P521,
                &key,
            )
            .map(|public| public.verify_raw(message, signature))
            .map_err(|_| IdentityError::InvalidSigningPublicKey)?,
            SigningKeyType::RsaSha256_2048
            | SigningKeyType::RsaSha384_3072
            | SigningKeyType::RsaSha512_4096 => {
                let public =
                    ghosts_i2p_crypto::legacy_signatures::RsaPublicKey::new(&key, &[1, 0, 1])
                        .map_err(|_| IdentityError::InvalidSigningPublicKey)?;
                let hash = match signing_type {
                    SigningKeyType::RsaSha256_2048 => {
                        ghosts_i2p_crypto::legacy_signatures::RsaHash::Sha256
                    }
                    SigningKeyType::RsaSha384_3072 => {
                        ghosts_i2p_crypto::legacy_signatures::RsaHash::Sha384
                    }
                    _ => ghosts_i2p_crypto::legacy_signatures::RsaHash::Sha512,
                };
                public.verify_pkcs1v15(hash, message, signature)
            }
            SigningKeyType::EdDsaSha512Ed25519
            | SigningKeyType::EdDsaSha512Ed25519Ph
            | SigningKeyType::RedDsaSha512Ed25519 => {
                let key: [u8; 32] = key
                    .as_slice()
                    .try_into()
                    .map_err(|_| IdentityError::InvalidSigningPublicKey)?;
                let signature: [u8; ED25519_SIGNATURE_LEN] =
                    signature.try_into().expect("length checked above");
                match signing_type {
                    SigningKeyType::RedDsaSha512Ed25519 => {
                        let public = RedDsaPublic::from_bytes(&key)
                            .map_err(|_| IdentityError::InvalidSigningPublicKey)?;
                        public.verify(message, &signature)
                    }
                    SigningKeyType::EdDsaSha512Ed25519Ph => {
                        let public = Ed25519Public::from_bytes(&key)
                            .map_err(|_| IdentityError::InvalidSigningPublicKey)?;
                        public.verify_ph_strict(message, &signature)
                    }
                    _ => {
                        let public = Ed25519Public::from_bytes(&key)
                            .map_err(|_| IdentityError::InvalidSigningPublicKey)?;
                        public.verify_strict(message, &signature)
                    }
                }
            }
            SigningKeyType::GostR3410CryptoProA => {
                ghosts_i2p_crypto::gost::GostPublicKey::from_bytes(
                    ghosts_i2p_crypto::gost::GostCurve::CryptoProA,
                    &key,
                )
                .map(|public| public.verify_raw(message, signature))
                .map_err(|_| IdentityError::InvalidSigningPublicKey)?
            }
            SigningKeyType::GostR3410Tc26A512 => {
                ghosts_i2p_crypto::gost::GostPublicKey::from_bytes(
                    ghosts_i2p_crypto::gost::GostCurve::Tc26A512,
                    &key,
                )
                .map(|public| public.verify_raw(message, signature))
                .map_err(|_| IdentityError::InvalidSigningPublicKey)?
            }
            SigningKeyType::Unknown(_) => {
                return Err(IdentityError::UnsupportedSigningKeyType(
                    signing_type.as_u16(),
                ));
            }
        })
    }

    /// Canonical I2P Base64 of the serialized identity.
    pub fn to_base64(&self) -> Result<String, IdentityError> {
        let bytes = self.to_bytes();
        let capacity =
            encoding::base64_encoded_len(bytes.len()).map_err(|_| IdentityError::Encoding)?;
        let mut out = vec![0u8; capacity];
        let limits = Limits {
            input: bytes.len(),
            output: capacity,
        };
        let written = encoding::base64_encode(&bytes, &mut out, limits)
            .map_err(|_| IdentityError::Encoding)?;
        out.truncate(written);
        String::from_utf8(out).map_err(|_| IdentityError::Encoding)
    }

    /// Parse an identity from canonical I2P Base64.
    pub fn from_base64(text: &str) -> Result<(Self, usize), IdentityError> {
        let input = text.as_bytes();
        let limits = Limits {
            input: input.len(),
            output: input.len(),
        };
        let decoded_len =
            encoding::base64_decoded_len(input, limits).map_err(|_| IdentityError::Encoding)?;
        let mut out = vec![0u8; decoded_len];
        let written = encoding::base64_decode(input, &mut out, limits)
            .map_err(|_| IdentityError::Encoding)?;
        if written != decoded_len {
            return Err(IdentityError::Encoding);
        }
        Self::from_bytes(&out)
    }
}

impl fmt::Debug for IdentityEx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityEx")
            .field("full_len", &self.full_len())
            .field("signing_key_type", &self.signing_key_type())
            .field("crypto_key_type", &self.crypto_key_type())
            .finish_non_exhaustive()
    }
}

/// The serialized length of the identity starting at `buffer`, if it fits.
///
/// Mirrors the reference `GetIdentityBufferLen`: `387 +` the big-endian
/// certificate length, or `None` when the buffer is too short.
#[must_use]
pub fn identity_buffer_len(buffer: &[u8]) -> Option<usize> {
    if buffer.len() < DEFAULT_IDENTITY_SIZE {
        return None;
    }
    let extended = usize::from(u16::from_be_bytes([buffer[385], buffer[386]]));
    let full = DEFAULT_IDENTITY_SIZE.checked_add(extended)?;
    (full <= buffer.len()).then_some(full)
}

fn hash_of(bytes: &[u8]) -> Hash32 {
    Hash32::from_bytes(ghosts_i2p_crypto::symmetric::hash::sha256(bytes))
}

/// Ed25519 signature length (kept local to avoid a public re-export collision).
const ED25519_SIGNATURE_LEN: usize = 64;
