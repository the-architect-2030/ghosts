//! Online Ed25519/X25519 identity key records (Identity.cpp, CryptoKey.h).
//!
//! # What this module does
//!
//! A modern Ghosts-I2P router or destination identity uses Ed25519 for signing and
//! X25519 for static encryption. This module owns both private keys, builds the
//! matching 391-byte standard identity (387 identity bytes + 4-byte key-type
//! certificate), signs messages, and imports/exports the reference-compatible
//! online private record.
//!
//! Hybrid `cryptoKeyType` values (M67) keep the same X25519 static key in the
//! identity slot and record the selected ML-KEM parameter set in the
//! certificate; the ML-KEM component is generated per handshake rather than
//! stored here.
//!
//! # Security notes
//!
//! [`PrivateKeys`] intentionally has no `Debug` or `Clone` implementation and
//! holds secrets in zeroizing wrappers where extracted. `from_bytes` and
//! `write_secret` operate on caller-owned plaintext buffers which the caller
//! must wipe after use.
//!
//! # Example
//!
//! ```
//! use ghosts_i2p_protocol::identity::{KeyRole, PrivateKeys};
//!
//! let keys = PrivateKeys::generate(KeyRole::Destination).expect("OS entropy");
//! let message = b"destination record";
//! let signature = keys.sign(message);
//! assert!(keys.identity().verify(message, &signature).expect("supported type"));
//! ```
use super::{CERTIFICATE_TYPE_KEY, CryptoKeyType, DEFAULT_IDENTITY_SIZE, Identity, IdentityEx};
use ghosts_i2p_crypto::modern::{
    ed25519::Ed25519Private, rng::random_array, x25519::X25519Private,
};
use zeroize::Zeroizing;

const SIGNING_TYPE: u16 = 7;
const PUBLIC_LEN: usize = DEFAULT_IDENTITY_SIZE + 4;

/// Whether a key record belongs to a router or a local destination.
///
/// The role is external to the on-disk record and must be supplied by the
/// caller; never infer it from a failed key check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyRole {
    /// Router identity; its X25519 public key occupies the first identity slot.
    Router,
    /// Destination identity; i2pd destinations reserve the first encryption
    /// slots for opaque padding, so the key is not stored there.
    Destination,
}

/// Failure while generating, importing or exporting modern private keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivateKeysError {
    /// The operating system did not provide usable random bytes.
    Entropy,
    /// The serialized record had the wrong length.
    Length,
    /// The certificate/signing/crypto key type is unsupported for this record.
    UnsupportedCertificate,
    /// The Ed25519 signing seed was all zero (offline signing key marker).
    OfflineSigningKey,
    /// The secret signing seed does not match the identity's public key.
    SigningKeyMismatch,
    /// The X25519 secret does not match the router identity's public key.
    EncryptionKeyMismatch,
}
impl std::fmt::Display for PrivateKeysError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "private key record: {self:?}")
    }
}
impl std::error::Error for PrivateKeysError {}

/// Online Ed25519/X25519 identity with its private keys.
///
/// This type intentionally does not implement `Debug` or `Clone` because it
/// contains long-lived secrets. Use [`Self::identity`] to inspect or publish
/// the public identity and [`Self::sign`] to sign protocol records.
pub struct PrivateKeys {
    role: KeyRole,
    identity: IdentityEx,
    encryption: X25519Private,
    signing: Ed25519Private,
}
impl PrivateKeys {
    /// Total plaintext record size in bytes: 391 public identity bytes plus
    /// 32-byte X25519 and 32-byte Ed25519 secrets.
    pub const SERIALIZED_LEN: usize = PUBLIC_LEN + 64;

    /// Generate a standard Ed25519/X25519 identity (no ML-KEM hybrid type).
    ///
    /// Fails with [`PrivateKeysError::Entropy`] if OS entropy is unavailable.
    pub fn generate(role: KeyRole) -> Result<Self, PrivateKeysError> {
        Self::generate_with_crypto(role, CryptoKeyType::EciesX25519Aead)
    }

    /// Generate an Ed25519/X25519 identity with the selected X25519-family
    /// crypto key type (`EciesX25519Aead` or an ML-KEM hybrid type). Hybrid
    /// identities keep the same X25519 static key in the identity slot; the
    /// ML-KEM component is generated per handshake.
    pub fn generate_with_crypto(
        role: KeyRole,
        crypto_type: CryptoKeyType,
    ) -> Result<Self, PrivateKeysError> {
        if !crypto_type.is_x25519_family() {
            return Err(PrivateKeysError::UnsupportedCertificate);
        }
        let signing = Ed25519Private::generate().map_err(|_| PrivateKeysError::Entropy)?;
        let encryption = X25519Private::generate().map_err(|_| PrivateKeysError::Entropy)?;
        let padding = random_array::<32>().map_err(|_| PrivateKeysError::Entropy)?;
        let mut bytes = [0; DEFAULT_IDENTITY_SIZE];
        for block in bytes[..352].as_chunks_mut::<32>().0 {
            block.copy_from_slice(&padding);
        }
        if role == KeyRole::Router {
            bytes[..32].copy_from_slice(encryption.public_key().as_bytes());
        }
        bytes[352..384].copy_from_slice(&signing.public_key().as_bytes());
        bytes[384..].copy_from_slice(&[CERTIFICATE_TYPE_KEY, 0, 4]);
        let types = [
            (SIGNING_TYPE >> 8) as u8,
            SIGNING_TYPE as u8,
            (crypto_type.as_u16() >> 8) as u8,
            crypto_type.as_u16() as u8,
        ];
        let identity = IdentityEx::from_standard(Identity { bytes }, types.to_vec());
        Ok(Self {
            role,
            identity,
            encryption,
            signing,
        })
    }

    /// Return the encryption/crypto key type recorded in the identity
    /// certificate (X25519 or one of the hybrid ML-KEM types).
    pub fn crypto_key_type(&self) -> CryptoKeyType {
        self.identity.crypto_key_type()
    }

    /// Import exactly one record. Caller owns and must wipe the source buffer.
    pub fn from_bytes(role: KeyRole, bytes: &[u8]) -> Result<Self, PrivateKeysError> {
        if bytes.len() != Self::SERIALIZED_LEN {
            return Err(PrivateKeysError::Length);
        }
        let (public, secret) = bytes.split_at(PUBLIC_LEN);
        if public[384..387] != [CERTIFICATE_TYPE_KEY, 0, 4]
            || public[387..389] != SIGNING_TYPE.to_be_bytes()
            || !CryptoKeyType::from_u16(u16::from_be_bytes([public[389], public[390]]))
                .is_x25519_family()
        {
            return Err(PrivateKeysError::UnsupportedCertificate);
        }
        let (identity, _) =
            IdentityEx::from_bytes(public).map_err(|_| PrivateKeysError::UnsupportedCertificate)?;
        let seed: &[u8; 32] = secret[32..].try_into().expect("fixed signing seed");
        if seed == &[0; 32] {
            return Err(PrivateKeysError::OfflineSigningKey);
        }
        let signing = Ed25519Private::from_seed(seed);
        if signing.public_key().as_bytes() != public[352..384] {
            return Err(PrivateKeysError::SigningKeyMismatch);
        }
        let encryption =
            X25519Private::from_bytes(secret[..32].try_into().expect("fixed X25519 slot"));
        if role == KeyRole::Router && encryption.public_key().as_bytes() != &public[..32] {
            return Err(PrivateKeysError::EncryptionKeyMismatch);
        }
        Ok(Self {
            role,
            identity,
            encryption,
            signing,
        })
    }

    /// Plaintext export into caller-owned storage. Wipe after use.
    pub fn write_secret(&self, out: &mut [u8; Self::SERIALIZED_LEN]) {
        out[..PUBLIC_LEN].copy_from_slice(&self.identity.to_bytes());
        out[PUBLIC_LEN..PUBLIC_LEN + 32]
            .copy_from_slice(&*Zeroizing::new(self.encryption.to_bytes()));
        out[PUBLIC_LEN + 32..].copy_from_slice(&*Zeroizing::new(self.signing.to_seed()));
    }

    /// Borrow the public identity (hash, key types and public key bytes).
    pub fn identity(&self) -> &IdentityEx {
        &self.identity
    }
    /// Borrow the long-term X25519 encryption/transport key without copying it.
    pub fn encryption_key(&self) -> &X25519Private {
        &self.encryption
    }
    /// Return whether these keys were generated/imported as router or
    /// destination keys.
    pub fn role(&self) -> KeyRole {
        self.role
    }
    /// Sign `message` with the Ed25519 signing key and return the 64-byte
    /// signature. Use [`IdentityEx::verify`] on [`Self::identity`] to check it.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message)
    }
    /// Internal copy of the 32-byte Ed25519 seed used for daily key blinding.
    pub(crate) fn signing_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_seed())
    }
}
