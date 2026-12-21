//! B33 daily offline key records and offline signing delegation material.
//!
//! # What this module does
//!
//! Offline signing lets a destination publish LeaseSet updates from a machine
//! that does not hold the long-term destination private key. A short-lived
//! transient key signs data records, and a delegation header proves that the
//! master identity authorized that transient key until an expiry time.
//!
//! Two forms are supported here:
//!
//! * [`OfflineSigningMaterial`]: a single master-signed transient Ed25519 key
//!   for standard offline LeaseSet2 publishing.
//! * [`B33OfflineKeys`]: the B33 daily record container, where each day's
//!   transient Ed25519 key is delegated by that day's blinded RedDSA key
//!   derived from the destination's Ed25519 master seed.
//!
//! # Wire format
//!
//! B33 records mirror pinned `Identity.h`/`Identity.cpp`: version 1 byte,
//! destination identity hash, big-endian entry count, then per-day entries
//! containing the delegation prefix (`expires || transient type || transient
//! public`) signed by the day's blinded RedDSA key and the transient Ed25519
//! private seed. Parsing is bounded by [`MAX_B33_OFFLINE_KEYS_LEN`] and
//! [`MAX_B33_OFFLINE_ENTRIES`], and signatures/expiries are checked when an
//! entry is selected.
//!
//! # Security notes
//!
//! Transient seeds are held in zeroizing storage inside the material object.
//! [`B33OfflineKeys::parse`] and [`OfflineSigningMaterial::for_master`] operate
//! on identity/key material supplied by the caller; callers remain responsible
//! for wiping any plaintext buffers they own. Invalid signatures, wrong
//! identity hashes and unsupported key types fail closed.
//!
//! # Example
//!
//! ```
//! use ghosts_i2p_core::time::Timestamp;
//! use ghosts_i2p_protocol::identity::{KeyRole, OfflineSigningMaterial, PrivateKeys};
//!
//! let keys = PrivateKeys::generate(KeyRole::Destination).expect("OS entropy");
//! let expires = Timestamp::from_seconds(1_800_000_000).expect("valid timestamp");
//! let material = OfflineSigningMaterial::for_master(&keys, expires).expect("delegate");
//! let signature = material.sign(b"lease set").expect("sign");
//! assert_eq!(signature.len(), 64);
//! ```
use super::{IdentityError, IdentityEx, KeyRole, PrivateKeys, SigningKeyType};
use ghosts_i2p_core::time::Timestamp;
use ghosts_i2p_crypto::{
    blinding::{BlindedPublicKey, date_string},
    modern::{
        ed25519::Ed25519Private,
        reddsa::{RedDsaPrivate, RedDsaPublic},
    },
};
use zeroize::Zeroizing;

/// B33 offline-key record format version byte.
pub const B33_OFFLINE_KEYS_VERSION: u8 = 1;
/// Length of the delegation prefix before the transient public key:
/// 4-byte expiry seconds plus 2-byte signing key type.
pub const OFFLINE_SIGNATURE_HEADER_LEN: usize = 6;
/// Maximum accepted serialized B33 offline-key container size, in bytes.
pub const MAX_B33_OFFLINE_KEYS_LEN: usize = 64 * 1024;
/// Maximum number of daily entries accepted in one B33 container.
pub const MAX_B33_OFFLINE_ENTRIES: usize = 256;
const SECONDS_PER_DAY: u64 = 86_400;
const ED25519_TYPE: u16 = 7;
const EDDSA_PUBLIC_LEN: usize = 32;
const EDDSA_PRIVATE_LEN: usize = 32;
const REDDSA_SIGNATURE_LEN: usize = 64;

/// Failure while creating, parsing or selecting offline signing material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflineError {
    /// A record was truncated, oversized or had trailing bytes.
    Length,
    /// The record version byte was not supported (version 1 is expected).
    Version,
    /// The record's identity hash did not match the supplied identity.
    Identity,
    /// The entry count was zero or above [`MAX_B33_OFFLINE_ENTRIES`].
    Count,
    /// A transient signing key type was unsupported or not Ed25519.
    KeyType,
    /// A delegation signature was invalid or did not verify.
    Signature,
    /// OS entropy was unavailable.
    Entropy,
    /// A timestamp was invalid, not whole seconds or out of range.
    Time,
    /// The supplied key had the wrong role (for example a router key where a
    /// destination key is required).
    Role,
}
impl std::fmt::Display for OfflineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "offline keys: {self:?}")
    }
}
impl std::error::Error for OfflineError {}
impl From<IdentityError> for OfflineError {
    fn from(_: IdentityError) -> Self {
        Self::Signature
    }
}

/// One verified transient-key delegation ready to sign a LeaseSet2 record.
pub struct OfflineSigningMaterial {
    /// UTC expiry time of the transient key's authorization.
    pub expires: Timestamp,
    /// Signing algorithm of the transient key (Ed25519 for this module).
    pub transient_type: SigningKeyType,
    /// 32-byte Ed25519 public key of the transient signer.
    pub transient_public: [u8; 32],
    /// Delegation bytes (`expires || type || transient public`) followed by
    /// the parent signature (master identity or daily blinded key).
    pub offline_signature: Vec<u8>,
    transient_seed: Zeroizing<[u8; 32]>,
}
impl std::fmt::Debug for OfflineSigningMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineSigningMaterial")
            .field("expires", &self.expires)
            .field("transient_type", &self.transient_type)
            .field("transient_public", &self.transient_public)
            .finish_non_exhaustive()
    }
}
impl OfflineSigningMaterial {
    /// Create a master-identity-signed delegation for standard LeaseSet2
    /// offline publishing (Ed25519 transient key).
    pub fn for_master(identity: &PrivateKeys, expires: Timestamp) -> Result<Self, OfflineError> {
        if identity.role() != KeyRole::Destination {
            return Err(OfflineError::Role);
        }
        if !expires.millis().is_multiple_of(1000) {
            return Err(OfflineError::Time);
        }
        let expires_secs = u32::try_from(expires.seconds()).map_err(|_| OfflineError::Time)?;
        let transient = Ed25519Private::generate().map_err(|_| OfflineError::Entropy)?;
        let transient_public = transient.public_key().as_bytes();
        let transient_seed = Zeroizing::new(transient.to_seed());
        let mut prefix = Vec::with_capacity(OFFLINE_SIGNATURE_HEADER_LEN + EDDSA_PUBLIC_LEN);
        prefix.extend_from_slice(&expires_secs.to_be_bytes());
        prefix.extend_from_slice(&ED25519_TYPE.to_be_bytes());
        prefix.extend_from_slice(&transient_public);
        let signature = identity.sign(&prefix);
        let mut offline_signature = prefix;
        offline_signature.extend_from_slice(&signature);
        Ok(Self {
            expires,
            transient_type: SigningKeyType::EdDsaSha512Ed25519,
            transient_public,
            offline_signature,
            transient_seed,
        })
    }

    /// Sign `message` with the transient Ed25519 key and return the 64-byte
    /// signature. Non-Ed25519 transient types fail with
    /// [`OfflineError::KeyType`].
    pub fn sign(&self, message: &[u8]) -> Result<[u8; 64], OfflineError> {
        match self.transient_type {
            SigningKeyType::EdDsaSha512Ed25519 => {
                let signing = Ed25519Private::from_seed(&self.transient_seed);
                Ok(signing.sign(message))
            }
            _ => Err(OfflineError::KeyType),
        }
    }
}

/// Opaque bounded B33 daily offline-key record container.
pub struct B33OfflineKeys {
    raw: Vec<u8>,
}
impl std::fmt::Debug for B33OfflineKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("B33OfflineKeys")
            .field("bytes", &self.raw.len())
            .finish_non_exhaustive()
    }
}
impl B33OfflineKeys {
    /// Generate daily offline entries for `days` consecutive UTC days beginning
    /// at the day containing `start_seconds`. Entries are signed by the daily
    /// blinded RedDSA key derived from the destination's Ed25519 master seed.
    pub fn generate(
        identity: &PrivateKeys,
        start_seconds: u64,
        days: u16,
    ) -> Result<Self, OfflineError> {
        if identity.role() != KeyRole::Destination {
            return Err(OfflineError::Role);
        }
        if days == 0 || usize::from(days) > MAX_B33_OFFLINE_ENTRIES {
            return Err(OfflineError::Count);
        }
        let identity_ref = identity.identity();
        let public_vec = identity_ref.signing_public_key()?;
        let public: [u8; 32] = public_vec
            .as_slice()
            .try_into()
            .map_err(|_| OfflineError::KeyType)?;
        let blinded =
            BlindedPublicKey::new(public, identity_ref.signing_key_type().as_u16(), false)
                .map_err(|_| OfflineError::KeyType)?;
        let seed = identity.signing_seed();
        let day_start = (start_seconds / SECONDS_PER_DAY) * SECONDS_PER_DAY;
        let mut raw = Vec::with_capacity(35 + usize::from(days) * 134);
        raw.push(B33_OFFLINE_KEYS_VERSION);
        raw.extend_from_slice(identity_ref.ident_hash().as_bytes());
        raw.extend_from_slice(&days.to_be_bytes());
        for offset in 0..u64::from(days) {
            let day = day_start
                .checked_add(offset * SECONDS_PER_DAY)
                .ok_or(OfflineError::Time)?;
            let expires = day.checked_add(SECONDS_PER_DAY).ok_or(OfflineError::Time)?;
            let expires = u32::try_from(expires).map_err(|_| OfflineError::Time)?;
            let date = date_string(day);
            let (blinded_scalar, _) = blinded
                .blind_private(&seed, &date)
                .map_err(|_| OfflineError::KeyType)?;
            let signer =
                RedDsaPrivate::from_bytes(&blinded_scalar).map_err(|_| OfflineError::KeyType)?;
            let transient = Ed25519Private::generate().map_err(|_| OfflineError::Entropy)?;
            let transient_public = transient.public_key().as_bytes();
            let transient_seed = Zeroizing::new(transient.to_seed());
            let mut prefix = Vec::with_capacity(OFFLINE_SIGNATURE_HEADER_LEN + EDDSA_PUBLIC_LEN);
            prefix.extend_from_slice(&expires.to_be_bytes());
            prefix.extend_from_slice(&ED25519_TYPE.to_be_bytes());
            prefix.extend_from_slice(&transient_public);
            let signature = signer.sign(&prefix).map_err(|_| OfflineError::Entropy)?;
            raw.extend_from_slice(&prefix);
            raw.extend_from_slice(&signature);
            raw.extend_from_slice(&*transient_seed);
        }
        let keys = Self { raw };
        keys.validate(identity_ref)?;
        Ok(keys)
    }

    /// Parse and structurally validate bytes appended after a destination keys
    /// record. The identity hash must match the public identity.
    pub fn parse(identity: &IdentityEx, raw: &[u8]) -> Result<Self, OfflineError> {
        if raw.len() > MAX_B33_OFFLINE_KEYS_LEN {
            return Err(OfflineError::Length);
        }
        let keys = Self { raw: raw.to_vec() };
        keys.validate(identity)?;
        Ok(keys)
    }

    /// Borrow the validated serialized B33 container bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    fn validate(&self, identity: &IdentityEx) -> Result<(), OfflineError> {
        if self.raw.len() < 35 {
            return Err(OfflineError::Length);
        }
        if self.raw[0] != B33_OFFLINE_KEYS_VERSION {
            return Err(OfflineError::Version);
        }
        if self.raw[1..33] != *identity.ident_hash().as_bytes() {
            return Err(OfflineError::Identity);
        }
        let count = usize::from(u16::from_be_bytes([self.raw[33], self.raw[34]]));
        if count == 0 || count > MAX_B33_OFFLINE_ENTRIES {
            return Err(OfflineError::Count);
        }
        let mut offset = 35usize;
        for _ in 0..count {
            let prefix_end = offset
                .checked_add(OFFLINE_SIGNATURE_HEADER_LEN + EDDSA_PUBLIC_LEN)
                .ok_or(OfflineError::Length)?;
            let signature_end = prefix_end
                .checked_add(REDDSA_SIGNATURE_LEN)
                .ok_or(OfflineError::Length)?;
            let end = signature_end
                .checked_add(EDDSA_PRIVATE_LEN)
                .ok_or(OfflineError::Length)?;
            if end > self.raw.len() {
                return Err(OfflineError::Length);
            }
            let kind = u16::from_be_bytes([self.raw[offset + 4], self.raw[offset + 5]]);
            if kind != ED25519_TYPE {
                return Err(OfflineError::KeyType);
            }
            offset = end;
        }
        if offset != self.raw.len() {
            return Err(OfflineError::Length);
        }
        Ok(())
    }

    /// Select and cryptographically verify the entry for `date` (`YYYYMMDD`).
    /// Returns `Ok(None)` if this record has no entry for that day.
    pub fn select(
        &self,
        identity: &IdentityEx,
        date: &[u8; 8],
    ) -> Result<Option<OfflineSigningMaterial>, OfflineError> {
        self.validate(identity)?;
        let public_vec = identity.signing_public_key()?;
        let public: [u8; 32] = public_vec
            .as_slice()
            .try_into()
            .map_err(|_| OfflineError::KeyType)?;
        let blinded = BlindedPublicKey::new(public, identity.signing_key_type().as_u16(), false)
            .map_err(|_| OfflineError::KeyType)?;
        let count = usize::from(u16::from_be_bytes([self.raw[33], self.raw[34]]));
        let mut offset = 35usize;
        for _ in 0..count {
            let expires_secs = u32::from_be_bytes([
                self.raw[offset],
                self.raw[offset + 1],
                self.raw[offset + 2],
                self.raw[offset + 3],
            ]);
            let prefix_end = offset + OFFLINE_SIGNATURE_HEADER_LEN + EDDSA_PUBLIC_LEN;
            let signature_end = prefix_end + REDDSA_SIGNATURE_LEN;
            let end = signature_end + EDDSA_PRIVATE_LEN;
            let expires = u64::from(expires_secs);
            if expires >= SECONDS_PER_DAY {
                let entry_date = date_string(expires - SECONDS_PER_DAY);
                if entry_date == *date {
                    let blinded_public = blinded
                        .blinded_public(date)
                        .map_err(|_| OfflineError::KeyType)?;
                    let verifier = RedDsaPublic::from_bytes(&blinded_public)
                        .map_err(|_| OfflineError::Signature)?;
                    let signature: [u8; REDDSA_SIGNATURE_LEN] = self.raw[prefix_end..signature_end]
                        .try_into()
                        .map_err(|_| OfflineError::Length)?;
                    if !verifier.verify(&self.raw[offset..prefix_end], &signature) {
                        return Err(OfflineError::Signature);
                    }
                    let transient_public: [u8; 32] = self.raw
                        [offset + OFFLINE_SIGNATURE_HEADER_LEN..prefix_end]
                        .try_into()
                        .map_err(|_| OfflineError::Length)?;
                    let transient_seed = Zeroizing::new(
                        self.raw[signature_end..end]
                            .try_into()
                            .map_err(|_| OfflineError::Length)?,
                    );
                    return Ok(Some(OfflineSigningMaterial {
                        expires: Timestamp::from_seconds(expires)
                            .map_err(|_| OfflineError::Time)?,
                        transient_type: SigningKeyType::EdDsaSha512Ed25519,
                        transient_public,
                        offline_signature: self.raw[offset..signature_end].to_vec(),
                        transient_seed,
                    }));
                }
            }
            offset = end;
        }
        Ok(None)
    }
}

/// Convenience helper: validate a `B33OfflineKeys` record for an identity and
/// return the day's verified material.
pub fn select_b33_offline_key(
    identity: &IdentityEx,
    keys: &B33OfflineKeys,
    date: &[u8; 8],
) -> Result<Option<OfflineSigningMaterial>, OfflineError> {
    keys.select(identity, date)
}
