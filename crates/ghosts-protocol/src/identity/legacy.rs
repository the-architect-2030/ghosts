//! Legacy I2P identity key records and offline signing delegation for
//! DSA-SHA1, NIST ECDSA P-256/P-384/P-521 and RSA identity signing types.
//!
//! The serialized private-key record follows pinned `Identity.cpp`: identity
//! bytes, crypto private key slot, signing private key slot, and (when the
//! signing slot is all zero) the offline delegation header, master signature
//! and transient private key. RSA compatibility identities store the raw
//! modulus in their signing key area and the fixed-width private exponent in
//! the signing slot; this module is self-contained and does not depend on a
//! native provider.
use super::{
    CERTIFICATE_TYPE_KEY, DEFAULT_IDENTITY_SIZE, Identity, IdentityError, IdentityEx, KeyRole,
    SigningKeyType,
};
use ghosts_core::encoding::{self, Limits};
use ghosts_crypto::{
    dsa::DsaPrivateKey,
    ecdsa::{Curve, EcdsaPrivateKey},
    ecies_p256,
    gost::{GostCurve, GostPrivateKey},
    legacy_encryption,
    legacy_signatures::{RsaHash, RsaPrivateKey, RsaPublicKey},
    modern::{rng::fill_random, x25519::X25519Private},
};
use zeroize::Zeroizing;

pub const MAX_LEGACY_KEYS_LEN: usize = 64 * 1024;
const OFFLINE_HEADER_LEN: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyKeysError {
    Length,
    UnsupportedSigningKeyType(u16),
    UnsupportedCryptoKeyType(u16),
    InvalidSigningKey,
    InvalidCryptoKey,
    SignatureMismatch,
    OfflineExpired,
    OfflineRequired,
    InvalidState,
    Entropy,
    Time,
    Encoding,
    OutputTooLarge,
}
impl std::fmt::Display for LegacyKeysError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "legacy identity keys: {self:?}")
    }
}
impl std::error::Error for LegacyKeysError {}
impl From<IdentityError> for LegacyKeysError {
    fn from(_: IdentityError) -> Self {
        Self::InvalidSigningKey
    }
}

enum SigningMaterial {
    Dsa(DsaPrivateKey),
    Ecdsa(EcdsaPrivateKey),
    Rsa(RsaPrivateKey),
    Gost(GostPrivateKey),
}
impl std::fmt::Debug for SigningMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningMaterial(..)")
    }
}
impl SigningMaterial {
    fn generate(kind: SigningKeyType) -> Result<Self, LegacyKeysError> {
        match kind {
            SigningKeyType::DsaSha1 => DsaPrivateKey::generate()
                .map(Self::Dsa)
                .map_err(|_| LegacyKeysError::Entropy),
            SigningKeyType::EcdsaSha256P256 => EcdsaPrivateKey::generate(Curve::P256)
                .map(Self::Ecdsa)
                .map_err(|_| LegacyKeysError::Entropy),
            SigningKeyType::EcdsaSha384P384 => EcdsaPrivateKey::generate(Curve::P384)
                .map(Self::Ecdsa)
                .map_err(|_| LegacyKeysError::Entropy),
            SigningKeyType::EcdsaSha512P521 => EcdsaPrivateKey::generate(Curve::P521)
                .map(Self::Ecdsa)
                .map_err(|_| LegacyKeysError::Entropy),
            SigningKeyType::RsaSha256_2048 => RsaPrivateKey::generate(2048)
                .map(Self::Rsa)
                .map_err(|_| LegacyKeysError::Entropy),
            SigningKeyType::RsaSha384_3072 => RsaPrivateKey::generate(3072)
                .map(Self::Rsa)
                .map_err(|_| LegacyKeysError::Entropy),
            SigningKeyType::RsaSha512_4096 => RsaPrivateKey::generate(4096)
                .map(Self::Rsa)
                .map_err(|_| LegacyKeysError::Entropy),
            SigningKeyType::GostR3410CryptoProA => GostPrivateKey::generate(GostCurve::CryptoProA)
                .map(Self::Gost)
                .map_err(|_| LegacyKeysError::Entropy),
            SigningKeyType::GostR3410Tc26A512 => GostPrivateKey::generate(GostCurve::Tc26A512)
                .map(Self::Gost)
                .map_err(|_| LegacyKeysError::Entropy),
            other => Err(LegacyKeysError::UnsupportedSigningKeyType(other.as_u16())),
        }
    }

    fn from_bytes(
        kind: SigningKeyType,
        private: &[u8],
        public: &[u8],
    ) -> Result<Self, LegacyKeysError> {
        let material = match kind {
            SigningKeyType::DsaSha1 => {
                let key = DsaPrivateKey::from_bytes(private)
                    .map_err(|_| LegacyKeysError::InvalidSigningKey)?;
                if key.public_key().to_bytes() != public {
                    return Err(LegacyKeysError::InvalidSigningKey);
                }
                Self::Dsa(key)
            }
            SigningKeyType::EcdsaSha256P256
            | SigningKeyType::EcdsaSha384P384
            | SigningKeyType::EcdsaSha512P521 => {
                let curve = match kind {
                    SigningKeyType::EcdsaSha256P256 => Curve::P256,
                    SigningKeyType::EcdsaSha384P384 => Curve::P384,
                    _ => Curve::P521,
                };
                let key = EcdsaPrivateKey::from_scalar_bytes(curve, private)
                    .map_err(|_| LegacyKeysError::InvalidSigningKey)?;
                if key.public_key().as_bytes() != public {
                    return Err(LegacyKeysError::InvalidSigningKey);
                }
                Self::Ecdsa(key)
            }
            SigningKeyType::RsaSha256_2048
            | SigningKeyType::RsaSha384_3072
            | SigningKeyType::RsaSha512_4096 => {
                let key = RsaPrivateKey::from_components(public, &[1, 0, 1], private)
                    .map_err(|_| LegacyKeysError::InvalidSigningKey)?;
                let probe = key
                    .sign_pkcs1v15(rsa_hash(kind), b"ghosts legacy identity probe")
                    .map_err(|_| LegacyKeysError::InvalidSigningKey)?;
                let check = RsaPublicKey::new(public, &[1, 0, 1])
                    .map_err(|_| LegacyKeysError::InvalidSigningKey)?;
                if !check.verify_pkcs1v15(rsa_hash(kind), b"ghosts legacy identity probe", &probe) {
                    return Err(LegacyKeysError::InvalidSigningKey);
                }
                Self::Rsa(key)
            }
            SigningKeyType::GostR3410CryptoProA | SigningKeyType::GostR3410Tc26A512 => {
                let curve = if kind == SigningKeyType::GostR3410CryptoProA {
                    GostCurve::CryptoProA
                } else {
                    GostCurve::Tc26A512
                };
                let key = GostPrivateKey::from_bytes(curve, private)
                    .map_err(|_| LegacyKeysError::InvalidSigningKey)?;
                if key.public_key().as_bytes() != public {
                    return Err(LegacyKeysError::InvalidSigningKey);
                }
                Self::Gost(key)
            }
            other => return Err(LegacyKeysError::UnsupportedSigningKeyType(other.as_u16())),
        };
        Ok(material)
    }

    fn kind(&self) -> SigningKeyType {
        match self {
            Self::Dsa(_) => SigningKeyType::DsaSha1,
            Self::Ecdsa(key) => match key.curve() {
                Curve::P256 => SigningKeyType::EcdsaSha256P256,
                Curve::P384 => SigningKeyType::EcdsaSha384P384,
                Curve::P521 => SigningKeyType::EcdsaSha512P521,
            },
            Self::Rsa(key) => match key.public_key().size_bytes() {
                256 => SigningKeyType::RsaSha256_2048,
                384 => SigningKeyType::RsaSha384_3072,
                _ => SigningKeyType::RsaSha512_4096,
            },
            Self::Gost(key) => match key.curve() {
                GostCurve::CryptoProA => SigningKeyType::GostR3410CryptoProA,
                GostCurve::Tc26A512 => SigningKeyType::GostR3410Tc26A512,
            },
        }
    }

    fn public_key_bytes(&self) -> Vec<u8> {
        match self {
            Self::Dsa(key) => key.public_key().to_bytes(),
            Self::Ecdsa(key) => key.public_key().as_bytes().to_vec(),
            Self::Rsa(key) => key.public_key().modulus_bytes(),
            Self::Gost(key) => key.public_key().as_bytes().to_vec(),
        }
    }

    fn private_key_bytes(&self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Dsa(key) => Zeroizing::new(key.to_bytes().to_vec()),
            Self::Ecdsa(key) => Zeroizing::new(key.scalar_bytes().to_vec()),
            Self::Rsa(key) => key.private_exponent_bytes(),
            Self::Gost(key) => Zeroizing::new(key.scalar_bytes().to_vec()),
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, LegacyKeysError> {
        match self {
            Self::Dsa(key) => Ok(key.sign_sha1(message).to_vec()),
            Self::Ecdsa(key) => key
                .sign_raw(message)
                .map_err(|_| LegacyKeysError::InvalidSigningKey),
            Self::Rsa(key) => key
                .sign_pkcs1v15(rsa_hash(self.kind()), message)
                .map_err(|_| LegacyKeysError::InvalidSigningKey),
            Self::Gost(key) => key
                .sign_raw(message)
                .map_err(|_| LegacyKeysError::InvalidSigningKey),
        }
    }
}

fn rsa_hash(kind: SigningKeyType) -> RsaHash {
    match kind {
        SigningKeyType::RsaSha256_2048 => RsaHash::Sha256,
        SigningKeyType::RsaSha384_3072 => RsaHash::Sha384,
        _ => RsaHash::Sha512,
    }
}

fn signing_private_len(kind: SigningKeyType) -> Result<usize, LegacyKeysError> {
    match kind {
        SigningKeyType::DsaSha1 => Ok(20),
        SigningKeyType::EcdsaSha256P256 => Ok(32),
        SigningKeyType::EcdsaSha384P384 => Ok(48),
        SigningKeyType::EcdsaSha512P521 => Ok(66),
        SigningKeyType::RsaSha256_2048
        | SigningKeyType::RsaSha384_3072
        | SigningKeyType::RsaSha512_4096 => kind
            .public_key_len()
            .ok_or(LegacyKeysError::UnsupportedSigningKeyType(kind.as_u16())),
        SigningKeyType::GostR3410CryptoProA => Ok(32),
        SigningKeyType::GostR3410Tc26A512 => Ok(64),
        other => Err(LegacyKeysError::UnsupportedSigningKeyType(other.as_u16())),
    }
}

fn crypto_private_len(kind: super::CryptoKeyType) -> Result<usize, LegacyKeysError> {
    match kind {
        super::CryptoKeyType::ElGamal | super::CryptoKeyType::EciesP256Sha256Aes256Cbc => Ok(256),
        super::CryptoKeyType::EciesX25519Aead
        | super::CryptoKeyType::EciesMlKem512X25519Aead
        | super::CryptoKeyType::EciesMlKem768X25519Aead
        | super::CryptoKeyType::EciesMlKem1024X25519Aead => Ok(32),
        super::CryptoKeyType::Unknown(value) => {
            Err(LegacyKeysError::UnsupportedCryptoKeyType(value))
        }
    }
}

fn generate_crypto(
    kind: super::CryptoKeyType,
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), LegacyKeysError> {
    match kind {
        super::CryptoKeyType::ElGamal => {
            let (private, public) =
                legacy_encryption::generate_keypair().map_err(|_| LegacyKeysError::Entropy)?;
            Ok((Zeroizing::new(private.to_vec()), public.to_vec()))
        }
        super::CryptoKeyType::EciesP256Sha256Aes256Cbc => {
            let (scalar, public) =
                ecies_p256::generate_keypair().map_err(|_| LegacyKeysError::Entropy)?;
            let mut private = Zeroizing::new(vec![0u8; 256]);
            private[..32].copy_from_slice(&scalar[..]);
            fill_random(&mut private[32..]).map_err(|_| LegacyKeysError::Entropy)?;
            Ok((private, public.to_vec()))
        }
        super::CryptoKeyType::EciesX25519Aead
        | super::CryptoKeyType::EciesMlKem512X25519Aead
        | super::CryptoKeyType::EciesMlKem768X25519Aead
        | super::CryptoKeyType::EciesMlKem1024X25519Aead => {
            let private = X25519Private::generate().map_err(|_| LegacyKeysError::Entropy)?;
            let public = *private.public_key().as_bytes();
            Ok((Zeroizing::new(private.to_bytes().to_vec()), public.to_vec()))
        }
        super::CryptoKeyType::Unknown(value) => {
            Err(LegacyKeysError::UnsupportedCryptoKeyType(value))
        }
    }
}

fn build_identity(
    signing: &SigningMaterial,
    crypto_type: super::CryptoKeyType,
    crypto_public: &[u8],
) -> Result<IdentityEx, LegacyKeysError> {
    let signing_type = signing.kind();
    let signing_public = signing.public_key_bytes();
    let expected =
        signing_type
            .public_key_len()
            .ok_or(LegacyKeysError::UnsupportedSigningKeyType(
                signing_type.as_u16(),
            ))?;
    if signing_public.len() != expected {
        return Err(LegacyKeysError::InvalidSigningKey);
    }
    let mut standard = [0u8; DEFAULT_IDENTITY_SIZE];
    fill_random(&mut standard[..256]).map_err(|_| LegacyKeysError::Entropy)?;
    if crypto_type.is_x25519_family() && crypto_public.len() == 32 {
        standard[..32].copy_from_slice(crypto_public);
    } else {
        let len = crypto_public.len().min(256);
        standard[..len].copy_from_slice(&crypto_public[..len]);
    }
    if signing_type == SigningKeyType::DsaSha1 {
        standard[256..384].copy_from_slice(&signing_public);
        return Ok(IdentityEx::from_standard(
            Identity { bytes: standard },
            Vec::new(),
        ));
    }
    let mut extended = Vec::with_capacity(4 + expected.saturating_sub(128));
    if expected <= 128 {
        fill_random(&mut standard[256..384 - expected]).map_err(|_| LegacyKeysError::Entropy)?;
        standard[384 - expected..384].copy_from_slice(&signing_public);
    } else {
        standard[256..384].copy_from_slice(&signing_public[..128]);
        extended.extend_from_slice(&signing_public[128..]);
    }
    let total_extended = 4usize
        .checked_add(extended.len())
        .ok_or(LegacyKeysError::Length)?;
    let extended_len = u16::try_from(total_extended).map_err(|_| LegacyKeysError::Length)?;
    standard[384] = CERTIFICATE_TYPE_KEY;
    standard[385..387].copy_from_slice(&extended_len.to_be_bytes());
    let mut full_extended = Vec::with_capacity(total_extended);
    full_extended.extend_from_slice(&signing_type.as_u16().to_be_bytes());
    full_extended.extend_from_slice(&crypto_type.as_u16().to_be_bytes());
    full_extended.extend_from_slice(&extended);
    Ok(IdentityEx::from_standard(
        Identity { bytes: standard },
        full_extended,
    ))
}

enum SigningState {
    Direct(SigningMaterial),
    Offline {
        offline_signature: Vec<u8>,
        transient_type: SigningKeyType,
        transient: SigningMaterial,
    },
}

/// Legacy private keys for compatibility identities (DSA/ECDSA/RSA) with
/// reference-style private record serialization and offline delegation.
pub struct LegacyPrivateKeys {
    role: KeyRole,
    identity: IdentityEx,
    crypto_private: Zeroizing<Vec<u8>>,
    signing: SigningState,
}
impl std::fmt::Debug for LegacyPrivateKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LegacyPrivateKeys")
            .field("role", &self.role)
            .field("signing_type", &self.signing_type())
            .field("is_offline", &self.is_offline())
            .finish_non_exhaustive()
    }
}
impl LegacyPrivateKeys {
    pub fn generate(
        role: KeyRole,
        signing_type: SigningKeyType,
        crypto_type: super::CryptoKeyType,
    ) -> Result<Self, LegacyKeysError> {
        if signing_type == SigningKeyType::DsaSha1 && crypto_type != super::CryptoKeyType::ElGamal {
            // Standard DSA-SHA1 identities have no KEY certificate and always
            // default to ElGamal for the encryption key type.
            return Err(LegacyKeysError::InvalidCryptoKey);
        }
        let signing = SigningMaterial::generate(signing_type)?;
        let (crypto_private, crypto_public) = generate_crypto(crypto_type)?;
        let identity = build_identity(&signing, crypto_type, &crypto_public)?;
        Ok(Self {
            role,
            identity,
            crypto_private,
            signing: SigningState::Direct(signing),
        })
    }

    pub fn identity(&self) -> &IdentityEx {
        &self.identity
    }
    pub fn role(&self) -> KeyRole {
        self.role
    }
    pub fn signing_type(&self) -> SigningKeyType {
        self.identity.signing_key_type()
    }
    pub fn crypto_key_type(&self) -> super::CryptoKeyType {
        self.identity.crypto_key_type()
    }
    pub fn is_offline(&self) -> bool {
        matches!(self.signing, SigningState::Offline { .. })
    }
    pub fn offline_signature(&self) -> Option<&[u8]> {
        match &self.signing {
            SigningState::Offline {
                offline_signature, ..
            } => Some(offline_signature),
            SigningState::Direct(_) => None,
        }
    }
    pub fn signature_len(&self) -> usize {
        match &self.signing {
            SigningState::Direct(material) => material
                .kind()
                .signature_len()
                .expect("supported signing type"),
            SigningState::Offline { transient_type, .. } => transient_type
                .signature_len()
                .expect("supported transient type"),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, LegacyKeysError> {
        match &self.signing {
            SigningState::Direct(material) => material.sign(message),
            SigningState::Offline { transient, .. } => transient.sign(message),
        }
    }

    /// Derive a time-limited offline delegation record using a fresh transient
    /// key of `transient_type`, signed by this identity's master signing key.
    pub fn create_offline_keys(
        &self,
        transient_type: SigningKeyType,
        expires: u32,
    ) -> Result<Self, LegacyKeysError> {
        if self.is_offline() {
            return Err(LegacyKeysError::InvalidState);
        }
        let transient = SigningMaterial::generate(transient_type)?;
        let public = transient.public_key_bytes();
        let mut prefix = Vec::with_capacity(OFFLINE_HEADER_LEN + public.len());
        prefix.extend_from_slice(&expires.to_be_bytes());
        prefix.extend_from_slice(&transient_type.as_u16().to_be_bytes());
        prefix.extend_from_slice(&public);
        let signature = self.sign(&prefix)?;
        if !self.identity.verify(&prefix, &signature)? {
            return Err(LegacyKeysError::SignatureMismatch);
        }
        let mut offline_signature = prefix;
        offline_signature.extend_from_slice(&signature);
        Ok(Self {
            role: self.role,
            identity: self.identity.clone(),
            crypto_private: Zeroizing::new(self.crypto_private.to_vec()),
            signing: SigningState::Offline {
                offline_signature,
                transient_type,
                transient,
            },
        })
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let identity = self.identity.to_bytes();
        let crypto_len = crypto_private_len(self.crypto_key_type()).unwrap_or(0);
        let master_len = signing_private_len(self.signing_type()).unwrap_or(0);
        let mut out = Vec::with_capacity(identity.len() + crypto_len + master_len + 512);
        out.extend_from_slice(&identity);
        out.extend_from_slice(&self.crypto_private);
        match &self.signing {
            SigningState::Direct(material) => {
                out.extend_from_slice(&material.private_key_bytes());
            }
            SigningState::Offline {
                offline_signature,
                transient,
                ..
            } => {
                out.resize(out.len() + master_len, 0);
                out.extend_from_slice(offline_signature);
                out.extend_from_slice(&transient.private_key_bytes());
            }
        }
        Zeroizing::new(out)
    }

    pub fn from_bytes(role: KeyRole, bytes: &[u8]) -> Result<Self, LegacyKeysError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self::from_bytes_at(role, bytes, now)
    }

    pub fn from_bytes_at(
        role: KeyRole,
        bytes: &[u8],
        now_secs: u64,
    ) -> Result<Self, LegacyKeysError> {
        if bytes.is_empty() || bytes.len() > MAX_LEGACY_KEYS_LEN {
            return Err(LegacyKeysError::Length);
        }
        let (identity, consumed) = IdentityEx::from_bytes(bytes)?;
        let crypto_type = identity.crypto_key_type();
        let crypto_len = crypto_private_len(crypto_type)?;
        let mut offset = consumed;
        let end = offset
            .checked_add(crypto_len)
            .ok_or(LegacyKeysError::Length)?;
        if end > bytes.len() {
            return Err(LegacyKeysError::Length);
        }
        let crypto_private = Zeroizing::new(bytes[offset..end].to_vec());
        offset = end;
        let signing_type = identity.signing_key_type();
        let signing_len = signing_private_len(signing_type)?;
        let end = offset
            .checked_add(signing_len)
            .ok_or(LegacyKeysError::Length)?;
        if end > bytes.len() {
            return Err(LegacyKeysError::Length);
        }
        let signing_slot = &bytes[offset..end];
        offset = end;
        let signing = if signing_slot.iter().all(|b| *b == 0) {
            let header_end = offset
                .checked_add(OFFLINE_HEADER_LEN)
                .ok_or(LegacyKeysError::Length)?;
            if header_end > bytes.len() {
                return Err(LegacyKeysError::Length);
            }
            let expires = u32::from_be_bytes(
                bytes[offset..offset + 4]
                    .try_into()
                    .map_err(|_| LegacyKeysError::Length)?,
            );
            if u64::from(expires) < now_secs {
                return Err(LegacyKeysError::OfflineExpired);
            }
            let transient_type = SigningKeyType::from_u16(u16::from_be_bytes([
                bytes[offset + 4],
                bytes[offset + 5],
            ]));
            let transient_public_len = transient_type.public_key_len().ok_or(
                LegacyKeysError::UnsupportedSigningKeyType(transient_type.as_u16()),
            )?;
            let prefix_end = header_end
                .checked_add(transient_public_len)
                .ok_or(LegacyKeysError::Length)?;
            let master_sig_len = identity.signature_len()?;
            let signature_end = prefix_end
                .checked_add(master_sig_len)
                .ok_or(LegacyKeysError::Length)?;
            if signature_end > bytes.len() {
                return Err(LegacyKeysError::Length);
            }
            let prefix = &bytes[offset..prefix_end];
            let master_signature = &bytes[prefix_end..signature_end];
            if !identity.verify(prefix, master_signature)? {
                return Err(LegacyKeysError::SignatureMismatch);
            }
            let transient_priv_len = signing_private_len(transient_type)?;
            let transient_end = signature_end
                .checked_add(transient_priv_len)
                .ok_or(LegacyKeysError::Length)?;
            if transient_end > bytes.len() {
                return Err(LegacyKeysError::Length);
            }
            let transient_public = &bytes[header_end..prefix_end];
            let transient = SigningMaterial::from_bytes(
                transient_type,
                &bytes[signature_end..transient_end],
                transient_public,
            )?;
            let offline_signature = bytes[offset..signature_end].to_vec();
            offset = transient_end;
            SigningState::Offline {
                offline_signature,
                transient_type,
                transient,
            }
        } else {
            let public = identity.signing_public_key()?;
            let material = SigningMaterial::from_bytes(signing_type, signing_slot, &public)?;
            SigningState::Direct(material)
        };
        if offset != bytes.len() {
            return Err(LegacyKeysError::Length);
        }
        Ok(Self {
            role,
            identity,
            crypto_private,
            signing,
        })
    }

    pub fn to_base64(&self) -> Result<String, LegacyKeysError> {
        let bytes = self.to_bytes();
        let capacity =
            encoding::base64_encoded_len(bytes.len()).map_err(|_| LegacyKeysError::Encoding)?;
        let mut out = vec![0u8; capacity];
        let limits = Limits {
            input: bytes.len(),
            output: capacity,
        };
        let written = encoding::base64_encode(&bytes, &mut out, limits)
            .map_err(|_| LegacyKeysError::Encoding)?;
        out.truncate(written);
        String::from_utf8(out).map_err(|_| LegacyKeysError::Encoding)
    }

    pub fn from_base64(role: KeyRole, text: &str) -> Result<Self, LegacyKeysError> {
        let input = text.as_bytes();
        let limits = Limits {
            input: input.len(),
            output: input.len(),
        };
        let decoded_len =
            encoding::base64_decoded_len(input, limits).map_err(|_| LegacyKeysError::Encoding)?;
        if decoded_len > MAX_LEGACY_KEYS_LEN {
            return Err(LegacyKeysError::OutputTooLarge);
        }
        let mut out = Zeroizing::new(vec![0u8; decoded_len]);
        let written = encoding::base64_decode(input, &mut out, limits)
            .map_err(|_| LegacyKeysError::Encoding)?;
        if written != decoded_len {
            return Err(LegacyKeysError::Encoding);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self::from_bytes_at(role, &out, now)
    }
}
