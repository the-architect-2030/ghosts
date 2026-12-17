//! Online Ed25519/X25519 records (Identity.cpp, CryptoKey.h).
use super::{CERTIFICATE_TYPE_KEY, DEFAULT_IDENTITY_SIZE, Identity, IdentityEx};
use ghosts_crypto::modern::{ed25519::Ed25519Private, rng::random_array, x25519::X25519Private};
use zeroize::Zeroizing;

const TYPES: [u8; 4] = [0, 7, 0, 4];
const PUBLIC_LEN: usize = DEFAULT_IDENTITY_SIZE + TYPES.len();

/// The role is external to the file. Never infer it from a failed key check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyRole {
    Router,
    /// i2pd destinations reserve the encryption slots for opaque padding.
    Destination,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivateKeysError {
    Entropy,
    Length,
    UnsupportedCertificate,
    OfflineSigningKey,
    SigningKeyMismatch,
    EncryptionKeyMismatch,
}
impl std::fmt::Display for PrivateKeysError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "private key record: {self:?}")
    }
}
impl std::error::Error for PrivateKeysError {}

/// No Debug or Clone: the record contains long-lived secrets.
pub struct PrivateKeys {
    role: KeyRole,
    identity: IdentityEx,
    encryption: X25519Private,
    signing: Ed25519Private,
}
impl PrivateKeys {
    pub const SERIALIZED_LEN: usize = PUBLIC_LEN + 64;

    pub fn generate(role: KeyRole) -> Result<Self, PrivateKeysError> {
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
        let identity = IdentityEx::from_standard(Identity { bytes }, TYPES.to_vec());
        Ok(Self {
            role,
            identity,
            encryption,
            signing,
        })
    }

    /// Import exactly one record. Caller owns and must wipe the source buffer.
    pub fn from_bytes(role: KeyRole, bytes: &[u8]) -> Result<Self, PrivateKeysError> {
        if bytes.len() != Self::SERIALIZED_LEN {
            return Err(PrivateKeysError::Length);
        }
        let (public, secret) = bytes.split_at(PUBLIC_LEN);
        if public[384..387] != [CERTIFICATE_TYPE_KEY, 0, 4] || public[387..] != TYPES {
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

    pub fn identity(&self) -> &IdentityEx {
        &self.identity
    }
    /// Borrow the long-term X25519 encryption/transport key without copying it.
    pub fn encryption_key(&self) -> &X25519Private {
        &self.encryption
    }
    pub fn role(&self) -> KeyRole {
        self.role
    }
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message)
    }
    /// Internal copy of the 32-byte Ed25519 seed used for daily key blinding.
    pub(crate) fn signing_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_seed())
    }
}
