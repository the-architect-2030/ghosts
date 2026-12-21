//! Encrypted LeaseSet2 (store type 5) outer envelope, client-auth decryption,
//! and builder for password/PSK or X25519 client-authorized hidden destinations.
//! Reference: pinned `libi2pd/Blinding.cpp`, `LeaseSet.cpp` (ReadFromBufferEncrypted,
//! LocalEncryptedLeaseSet2) and the LeaseSet2 encryption specification.
use super::{
    ENCRYPTED, ENCRYPTED_PUBLICATION, Error, LeaseSet, MAX_RECORD_LEN, MAX_WINDOW_MS, META,
    MetaLeaseSet, OFFLINE, STANDARD, UNPUBLISHED, seconds, verify_signing_key,
};
use crate::identity::{
    IdentityError, KeyRole, OfflineSigningMaterial, PrivateKeys, SigningKeyType,
};
use ghosts_i2p_core::{time::Timestamp, wire::ByteCursor};
use ghosts_i2p_crypto::{
    blinding::{BlindedPublicKey, date_string},
    modern::{
        reddsa::{RedDsaPrivate, RedDsaPublic},
        rng::random_array,
        x25519::{X25519Private, X25519Public},
    },
    symmetric::{chacha::chacha20_xor_with_counter, kdf::hkdf_sha256},
};
use std::time::Duration;
use zeroize::{Zeroize, Zeroizing};

const MAX_AUTH_CLIENTS: usize = 64;
type AuthCookie = Option<Zeroizing<[u8; 32]>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptedError {
    OuterTooShort,
    InvalidOuterKeyType,
    UnsupportedKeyType,
    InvalidBlinding,
    MalformedAuth,
    UnsupportedAuth,
    AuthRequired,
    AuthFailed,
    UnexpectedInnerType,
    Crypto,
}
impl From<EncryptedError> for Error {
    fn from(e: EncryptedError) -> Self {
        Self::Encrypted(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMethod {
    None,
    /// X25519 client public keys (`cpk_i`); the client decrypts with its `csk_i`.
    Dh(Vec<[u8; 32]>),
    /// Symmetric pre-shared keys (`psk_i`).
    Psk(Vec<[u8; 32]>),
}

/// A client decryption secret; Debug never reveals key bytes.
pub enum ClientSecret {
    Dh(Zeroizing<[u8; 32]>),
    Psk(Zeroizing<[u8; 32]>),
    /// Raw 32-byte secret interpreted as DH private key or PSK according to
    /// the outer authentication scheme (matching i2pd's `leaseSetPrivKey`).
    Raw(Zeroizing<[u8; 32]>),
}
impl ClientSecret {
    pub fn dh(key: [u8; 32]) -> Self {
        Self::Dh(Zeroizing::new(key))
    }
    pub fn psk(key: [u8; 32]) -> Self {
        Self::Psk(Zeroizing::new(key))
    }
    pub fn raw(key: [u8; 32]) -> Self {
        Self::Raw(Zeroizing::new(key))
    }
}
impl std::fmt::Debug for ClientSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dh(_) => f.write_str("ClientSecret::Dh(..)"),
            Self::Psk(_) => f.write_str("ClientSecret::Psk(..)"),
            Self::Raw(_) => f.write_str("ClientSecret::Raw(..)"),
        }
    }
}

struct OuterDelegation<'a> {
    expires: Timestamp,
    signed: &'a [u8],
    signature: &'a [u8],
    transient_type: SigningKeyType,
    transient: [u8; 32],
}

/// Parsed but unauthenticated EncryptedLeaseSet2 body (DatabaseStore type byte
/// excluded). Use [`Self::verify_outer`] or [`Self::decrypt`].
pub struct EncryptedLeaseSet<'a> {
    blinded_sig_type: u16,
    blinded_public: [u8; 32],
    published: Timestamp,
    expires: Timestamp,
    flags: u16,
    delegation: Option<OuterDelegation<'a>>,
    ciphertext: &'a [u8],
    body: &'a [u8],
    signature: &'a [u8],
    raw: &'a [u8],
}

fn parse_outer_delegation<'a>(
    cursor: &mut ByteCursor<'a>,
    tail: &'a [u8],
) -> Result<OuterDelegation<'a>, Error> {
    let start = cursor.position();
    let expires = seconds(cursor.read_u32_be()?);
    let raw_kind = cursor.read_u16_be()?;
    let transient_type = SigningKeyType::from_u16(raw_kind);
    if !matches!(
        transient_type,
        SigningKeyType::EdDsaSha512Ed25519
            | SigningKeyType::EdDsaSha512Ed25519Ph
            | SigningKeyType::RedDsaSha512Ed25519
    ) {
        return Err(IdentityError::UnsupportedSigningKeyType(raw_kind).into());
    }
    let transient: [u8; 32] = cursor.read_array()?;
    let signed = &tail[start..cursor.position()];
    let signature = cursor.read_bytes(64)?;
    Ok(OuterDelegation {
        expires,
        signed,
        signature,
        transient_type,
        transient,
    })
}

impl<'a> EncryptedLeaseSet<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD_LEN {
            return Err(Error::Oversized);
        }
        let mut cursor = ByteCursor::new(bytes);
        let blinded_sig_type = cursor.read_u16_be()?;
        let blinded_type = SigningKeyType::from_u16(blinded_sig_type);
        if !matches!(
            blinded_type,
            SigningKeyType::EdDsaSha512Ed25519
                | SigningKeyType::EdDsaSha512Ed25519Ph
                | SigningKeyType::RedDsaSha512Ed25519
        ) {
            return Err(EncryptedError::InvalidOuterKeyType.into());
        }
        let blinded_public: [u8; 32] = cursor.read_array()?;
        let published = seconds(cursor.read_u32_be()?);
        let duration = u64::from(cursor.read_u16_be()?);
        let expires = Timestamp::from_millis(published.millis() + duration * 1000);
        let flags = cursor.read_u16_be()?;
        if flags & !(OFFLINE | UNPUBLISHED | ENCRYPTED_PUBLICATION) != 0
            || (flags & UNPUBLISHED != 0 && flags & ENCRYPTED_PUBLICATION != 0)
        {
            return Err(Error::Flags);
        }
        let delegation = if flags & OFFLINE != 0 {
            Some(parse_outer_delegation(&mut cursor, bytes)?)
        } else {
            None
        };
        let cipher_len = usize::from(cursor.read_u16_be()?);
        let ciphertext = cursor.read_bytes(cipher_len)?;
        let body = &bytes[..cursor.position()];
        let signature = cursor.read_bytes(64)?;
        cursor.finish().map_err(|_| Error::TrailingBytes)?;
        Ok(Self {
            blinded_sig_type,
            blinded_public,
            published,
            expires,
            flags,
            delegation,
            ciphertext,
            body,
            signature,
            raw: bytes,
        })
    }

    pub fn blinded_sig_type(&self) -> u16 {
        self.blinded_sig_type
    }
    pub fn blinded_public(&self) -> &[u8; 32] {
        &self.blinded_public
    }
    pub fn published(&self) -> Timestamp {
        self.published
    }
    pub fn expires(&self) -> Timestamp {
        self.expires
    }
    pub fn flags(&self) -> u16 {
        self.flags
    }
    pub fn ciphertext(&self) -> &'a [u8] {
        self.ciphertext
    }
    pub fn raw(&self) -> &'a [u8] {
        self.raw
    }
    /// NetDb store key for an encrypted LeaseSet: SHA-256(blinded sig type ||
    /// blinded public key).
    pub fn store_hash(&self) -> [u8; 32] {
        ghosts_i2p_crypto::symmetric::hash::sha256_parts(&[
            &self.blinded_sig_type.to_be_bytes(),
            &self.blinded_public,
        ])
    }

    fn verify_signature(&self, now: Timestamp) -> Result<(), Error> {
        let mut signed = Vec::with_capacity(1 + self.body.len());
        signed.push(ENCRYPTED);
        signed.extend_from_slice(self.body);
        let outer_kind = SigningKeyType::from_u16(self.blinded_sig_type);
        if let Some(d) = &self.delegation {
            if d.expires <= now || d.expires < self.expires {
                return Err(Error::ExpiredDelegation);
            }
            if !verify_signing_key(outer_kind, &self.blinded_public, d.signed, d.signature)? {
                return Err(Error::InvalidDelegation);
            }
            if !verify_signing_key(d.transient_type, &d.transient, &signed, self.signature)? {
                return Err(Error::InvalidSignature);
            }
        } else if !verify_signing_key(outer_kind, &self.blinded_public, &signed, self.signature)? {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }

    /// Checks outer signature and freshness without decrypting the inner record.
    pub fn verify_outer(&self, now: Timestamp, future_skew: Duration) -> Result<(), Error> {
        let ahead = self.published.millis().saturating_sub(now.millis());
        if ahead > MAX_WINDOW_MS || Duration::from_millis(ahead) > future_skew {
            return Err(Error::Future);
        }
        if now.millis().saturating_sub(self.published.millis()) > MAX_WINDOW_MS {
            return Err(Error::Expired);
        }
        if self
            .expires
            .millis()
            .saturating_sub(self.published.millis())
            > MAX_WINDOW_MS
        {
            return Err(Error::InvalidLifetime);
        }
        self.verify_signature(now)
    }

    /// Decrypts both encryption layers and authenticates the inner LeaseSet.
    ///
    /// `destination` is the original destination key descriptor (from an
    /// identity or a parsed b33 address). With client authorization enabled,
    /// `secret` must be the matching X25519 private key or PSK.
    pub fn decrypt(
        &self,
        destination: &BlindedPublicKey,
        secret: Option<&ClientSecret>,
        now: Timestamp,
        future_skew: Duration,
    ) -> Result<DecryptedLeaseSet, Error> {
        self.verify_outer(now, future_skew)?;
        if self.blinded_sig_type != destination.blinded_sig_type() {
            return Err(EncryptedError::UnsupportedKeyType.into());
        }
        let date = date_string(self.published.seconds());
        let expected_blinded = destination
            .blinded_public(&date)
            .map_err(|_| EncryptedError::InvalidBlinding)?;
        if expected_blinded != self.blinded_public {
            return Err(EncryptedError::InvalidBlinding.into());
        }
        let subcredential = destination.subcredential(&expected_blinded);
        if self.ciphertext.len() < 32 {
            return Err(EncryptedError::OuterTooShort.into());
        }
        let published_secs =
            u32::try_from(self.published.seconds()).map_err(|_| Error::TimestampRange)?;
        let timestamp_bytes = published_secs.to_be_bytes();
        let outer_salt = &self.ciphertext[..32];
        let encrypted_outer = &self.ciphertext[32..];
        let mut outer_input = [0u8; 36];
        outer_input[..32].copy_from_slice(&subcredential);
        outer_input[32..].copy_from_slice(&timestamp_bytes);
        let mut keys1 = [0u8; 64];
        hkdf_sha256(outer_salt, &outer_input, b"ELS2_L1K", &mut keys1)
            .map_err(|_| EncryptedError::Crypto)?;
        let mut outer_plain = encrypted_outer.to_vec();
        chacha20_xor_with_counter(
            keys1[..32].try_into().expect("fixed key"),
            1,
            keys1[32..44].try_into().expect("fixed nonce"),
            &mut outer_plain,
        );
        keys1.zeroize();
        if outer_plain.is_empty() {
            return Err(EncryptedError::OuterTooShort.into());
        }
        let flag = outer_plain[0];
        let (auth_len, auth_cookie) =
            self.parse_auth(&outer_plain, flag, secret, &subcredential, &timestamp_bytes)?;
        let inner_start = 1usize
            .checked_add(auth_len)
            .ok_or(EncryptedError::MalformedAuth)?;
        if outer_plain.len() < inner_start + 32 + 1 {
            return Err(EncryptedError::OuterTooShort.into());
        }
        let inner_salt = &outer_plain[inner_start..inner_start + 32];
        let encrypted_inner = &outer_plain[inner_start + 32..];
        let mut keys2 = [0u8; 64];
        if let Some(cookie) = &auth_cookie {
            let mut inner_input = [0u8; 68];
            inner_input[..32].copy_from_slice(&cookie[..]);
            inner_input[32..64].copy_from_slice(&subcredential);
            inner_input[64..].copy_from_slice(&timestamp_bytes);
            hkdf_sha256(inner_salt, &inner_input, b"ELS2_L2K", &mut keys2)
                .map_err(|_| EncryptedError::Crypto)?;
        } else {
            hkdf_sha256(inner_salt, &outer_input, b"ELS2_L2K", &mut keys2)
                .map_err(|_| EncryptedError::Crypto)?;
        }
        let mut inner_plain = encrypted_inner.to_vec();
        chacha20_xor_with_counter(
            keys2[..32].try_into().expect("fixed key"),
            1,
            keys2[32..44].try_into().expect("fixed nonce"),
            &mut inner_plain,
        );
        keys2.zeroize();
        let store_type = *inner_plain
            .first()
            .ok_or(EncryptedError::UnexpectedInnerType)?;
        let inner_body = &inner_plain[1..];
        match store_type {
            STANDARD => {
                let record = LeaseSet::parse(STANDARD, inner_body)?;
                record.verify(now, future_skew)?;
            }
            META => {
                let record = MetaLeaseSet::parse(inner_body)?;
                record.verify(now, future_skew)?;
            }
            _ => return Err(EncryptedError::UnexpectedInnerType.into()),
        }
        let store_hash = destination
            .store_hash(&date)
            .map_err(|_| EncryptedError::InvalidBlinding)?;
        Ok(DecryptedLeaseSet {
            store_type,
            body: inner_plain[1..].to_vec(),
            store_hash,
            published: self.published,
            expires: self.expires,
        })
    }

    fn parse_auth(
        &self,
        outer_plain: &[u8],
        flag: u8,
        secret: Option<&ClientSecret>,
        subcredential: &[u8; 32],
        timestamp: &[u8; 4],
    ) -> Result<(usize, AuthCookie), Error> {
        if flag & 0x01 == 0 {
            if flag != 0 {
                return Err(EncryptedError::UnsupportedAuth.into());
            }
            return Ok((0, None));
        }
        let (scheme_dh, salt_or_epk, offset) = if flag & 0x0e == 0 {
            if flag != 0x01 {
                return Err(EncryptedError::UnsupportedAuth.into());
            }
            if outer_plain.len() < 1 + 32 + 2 {
                return Err(EncryptedError::MalformedAuth.into());
            }
            let mut epk = [0u8; 32];
            epk.copy_from_slice(&outer_plain[1..33]);
            (true, epk, 33usize)
        } else if flag == 0x03 {
            if outer_plain.len() < 1 + 32 + 2 {
                return Err(EncryptedError::MalformedAuth.into());
            }
            let mut salt = [0u8; 32];
            salt.copy_from_slice(&outer_plain[1..33]);
            (false, salt, 33usize)
        } else {
            return Err(EncryptedError::UnsupportedAuth.into());
        };
        let num_clients = usize::from(u16::from_be_bytes([
            outer_plain[offset],
            outer_plain[offset + 1],
        ]));
        let offset = offset + 2;
        let clients_len = num_clients
            .checked_mul(40)
            .ok_or(EncryptedError::MalformedAuth)?;
        if num_clients > MAX_AUTH_CLIENTS || outer_plain.len() < offset + clients_len {
            return Err(EncryptedError::MalformedAuth.into());
        }
        let auth_len = offset - 1 + clients_len;
        let secret = secret.ok_or(EncryptedError::AuthRequired)?;
        let okm = match (scheme_dh, secret) {
            (true, ClientSecret::Dh(csk) | ClientSecret::Raw(csk)) => {
                let private = X25519Private::from_bytes(csk);
                let shared = private
                    .diffie_hellman(&X25519Public::from_bytes(salt_or_epk))
                    .ok_or(EncryptedError::AuthFailed)?;
                let mut auth_input = [0u8; 100];
                auth_input[..32].copy_from_slice(shared.as_bytes());
                auth_input[32..64].copy_from_slice(private.public_key().as_bytes());
                auth_input[64..96].copy_from_slice(subcredential);
                auth_input[96..].copy_from_slice(timestamp);
                let mut okm = [0u8; 64];
                hkdf_sha256(&salt_or_epk, &auth_input, b"ELS2_XCA", &mut okm)
                    .map_err(|_| EncryptedError::Crypto)?;
                okm
            }
            (false, ClientSecret::Psk(psk) | ClientSecret::Raw(psk)) => {
                let mut auth_input = [0u8; 68];
                auth_input[..32].copy_from_slice(&psk[..]);
                auth_input[32..64].copy_from_slice(subcredential);
                auth_input[64..].copy_from_slice(timestamp);
                let mut okm = [0u8; 64];
                hkdf_sha256(&salt_or_epk, &auth_input, b"ELS2PSKA", &mut okm)
                    .map_err(|_| EncryptedError::Crypto)?;
                okm
            }
            _ => return Err(EncryptedError::AuthFailed.into()),
        };
        let clients = &outer_plain[offset..offset + clients_len];
        for entry in clients.as_chunks::<40>().0 {
            if entry[..8] == okm[44..52] {
                let cookie = &entry[8..40];
                let mut cookie: Zeroizing<[u8; 32]> = Zeroizing::new(
                    cookie
                        .try_into()
                        .map_err(|_| EncryptedError::MalformedAuth)?,
                );
                chacha20_xor_with_counter(
                    okm[..32].try_into().expect("fixed key"),
                    1,
                    okm[32..44].try_into().expect("fixed nonce"),
                    &mut cookie[..],
                );
                return Ok((auth_len, Some(cookie)));
            }
        }
        Err(EncryptedError::AuthFailed.into())
    }
}

/// Decrypted and inner-verified LeaseSet content. `body` excludes the inner
/// LeaseSet type byte and can be parsed with [`LeaseSet::parse`] (type 3) or
/// [`MetaLeaseSet::parse`] (type 7).
pub struct DecryptedLeaseSet {
    pub store_type: u8,
    pub body: Vec<u8>,
    pub store_hash: [u8; 32],
    pub published: Timestamp,
    pub expires: Timestamp,
}
impl DecryptedLeaseSet {
    pub fn standard(&self) -> Result<LeaseSet<'_>, Error> {
        if self.store_type != STANDARD {
            return Err(EncryptedError::UnexpectedInnerType.into());
        }
        LeaseSet::parse(STANDARD, &self.body)
    }
    pub fn meta(&self) -> Result<MetaLeaseSet<'_>, Error> {
        if self.store_type != META {
            return Err(EncryptedError::UnexpectedInnerType.into());
        }
        MetaLeaseSet::parse(&self.body)
    }
}

struct BuildRandomness {
    outer_salt: [u8; 32],
    inner_salt: [u8; 32],
    auth_cookie: [u8; 32],
    auth_salt: [u8; 32],
    ephemeral: [u8; 32],
}

/// Builds an outer EncryptedLeaseSet2 body (DatabaseStore type byte excluded).
///
/// `inner_body` must be a valid signed standard LeaseSet2 (type 3) or
/// MetaLeaseSet2 (type 7) body without its leading store type byte. The outer
/// expiration is capped at the next UTC midnight like i2pd.
pub fn build_encrypted(
    identity: &PrivateKeys,
    inner_store_type: u8,
    inner_body: &[u8],
    published: Timestamp,
    auth: &AuthMethod,
) -> Result<Vec<u8>, Error> {
    let randomness = fresh_randomness()?;
    build_encrypted_with(
        identity,
        inner_store_type,
        inner_body,
        published,
        auth,
        &randomness,
        None,
    )
}

/// Build an outer EncryptedLeaseSet2 whose outer blinded signature is replaced
/// by a verified daily offline delegation and an Ed25519 transient signer.
pub fn build_encrypted_offline(
    identity: &PrivateKeys,
    inner_store_type: u8,
    inner_body: &[u8],
    published: Timestamp,
    auth: &AuthMethod,
    signing: &OfflineSigningMaterial,
) -> Result<Vec<u8>, Error> {
    let randomness = fresh_randomness()?;
    build_encrypted_with(
        identity,
        inner_store_type,
        inner_body,
        published,
        auth,
        &randomness,
        Some(signing),
    )
}

fn fresh_randomness() -> Result<BuildRandomness, Error> {
    Ok(BuildRandomness {
        outer_salt: random_array().map_err(|_| Error::Entropy)?,
        inner_salt: random_array().map_err(|_| Error::Entropy)?,
        auth_cookie: random_array().map_err(|_| Error::Entropy)?,
        auth_salt: random_array().map_err(|_| Error::Entropy)?,
        ephemeral: random_array().map_err(|_| Error::Entropy)?,
    })
}

fn build_encrypted_with(
    identity: &PrivateKeys,
    inner_store_type: u8,
    inner_body: &[u8],
    published: Timestamp,
    auth: &AuthMethod,
    randomness: &BuildRandomness,
    offline: Option<&OfflineSigningMaterial>,
) -> Result<Vec<u8>, Error> {
    if identity.role() != KeyRole::Destination {
        return Err(Error::WrongRole);
    }
    if !published.millis().is_multiple_of(1000) {
        return Err(Error::TimestampRange);
    }
    let published_secs = u32::try_from(published.seconds()).map_err(|_| Error::TimestampRange)?;
    if inner_store_type != STANDARD && inner_store_type != META {
        return Err(EncryptedError::UnexpectedInnerType.into());
    }
    if inner_store_type == META {
        let _ = MetaLeaseSet::parse(inner_body)?;
    } else {
        let _ = LeaseSet::parse(STANDARD, inner_body)?;
    }
    let identity_ref = identity.identity();
    let public_vec = identity_ref.signing_public_key()?;
    let public_key: [u8; 32] = public_vec.as_slice().try_into().map_err(|_| {
        IdentityError::UnknownSigningKeyLength(identity_ref.signing_key_type().as_u16())
    })?;
    let sig_type = identity_ref.signing_key_type().as_u16();
    if sig_type != 7 {
        return Err(EncryptedError::InvalidOuterKeyType.into());
    }
    let blinded_key = BlindedPublicKey::new(public_key, sig_type, false)
        .map_err(|_| EncryptedError::InvalidBlinding)?;
    let date = date_string(published.seconds());
    let (blinded_public, signer, offline_delegation) = if let Some(signing) = offline {
        if signing.offline_signature.len() != 38 + 64
            || signing.transient_type != SigningKeyType::EdDsaSha512Ed25519
            || signing.expires.seconds() < published.seconds()
        {
            return Err(Error::InvalidDelegation);
        }
        let expires =
            u32::try_from(signing.expires.seconds()).map_err(|_| Error::InvalidDelegation)?;
        if signing.offline_signature[..4] != expires.to_be_bytes()
            || signing.offline_signature[4..6] != 7u16.to_be_bytes()
            || signing.offline_signature[6..38] != signing.transient_public
        {
            return Err(Error::InvalidDelegation);
        }
        let blinded_public = blinded_key
            .blinded_public(&date)
            .map_err(|_| EncryptedError::InvalidBlinding)?;
        let verifier =
            RedDsaPublic::from_bytes(&blinded_public).map_err(|_| Error::InvalidDelegation)?;
        let signature: [u8; 64] = signing.offline_signature[38..]
            .try_into()
            .map_err(|_| Error::InvalidDelegation)?;
        if !verifier.verify(&signing.offline_signature[..38], &signature) {
            return Err(Error::InvalidDelegation);
        }
        (
            blinded_public,
            None,
            Some(signing.offline_signature.as_slice()),
        )
    } else {
        let seed = identity.signing_seed();
        let (blinded_scalar, blinded_public) = blinded_key
            .blind_private(&seed, &date)
            .map_err(|_| EncryptedError::InvalidBlinding)?;
        let signer = RedDsaPrivate::from_bytes(&blinded_scalar)
            .map_err(|_| EncryptedError::InvalidBlinding)?;
        (blinded_public, Some(signer), None)
    };
    let subcredential = blinded_key.subcredential(&blinded_public);
    let mut outer_input = [0u8; 36];
    outer_input[..32].copy_from_slice(&subcredential);
    outer_input[32..].copy_from_slice(&published_secs.to_be_bytes());
    let (client_count, layer1_flag) = match auth {
        AuthMethod::None => (0usize, 0u8),
        AuthMethod::Dh(keys) => {
            if keys.is_empty() || keys.len() > MAX_AUTH_CLIENTS {
                return Err(EncryptedError::MalformedAuth.into());
            }
            (keys.len(), 0x01u8)
        }
        AuthMethod::Psk(keys) => {
            if keys.is_empty() || keys.len() > MAX_AUTH_CLIENTS {
                return Err(EncryptedError::MalformedAuth.into());
            }
            (keys.len(), 0x03u8)
        }
    };
    // Layer 2 inner plaintext = store type || inner body.
    let mut inner_plain = Vec::with_capacity(1 + inner_body.len());
    inner_plain.push(inner_store_type);
    inner_plain.extend_from_slice(inner_body);
    let mut keys2 = [0u8; 64];
    let auth_extra = if client_count == 0 {
        0usize
    } else {
        32 + 2 + client_count * 40
    };
    let inner_input: Zeroizing<[u8; 68]> = if client_count == 0 {
        let mut input = Zeroizing::new([0u8; 68]);
        input[..36].copy_from_slice(&outer_input);
        hkdf_sha256(
            &randomness.inner_salt,
            &input[..36],
            b"ELS2_L2K",
            &mut keys2,
        )
        .map_err(|_| EncryptedError::Crypto)?;
        input
    } else {
        let mut input = Zeroizing::new([0u8; 68]);
        input[..32].copy_from_slice(&randomness.auth_cookie);
        input[32..64].copy_from_slice(&subcredential);
        input[64..].copy_from_slice(&published_secs.to_be_bytes());
        hkdf_sha256(&randomness.inner_salt, &input[..], b"ELS2_L2K", &mut keys2)
            .map_err(|_| EncryptedError::Crypto)?;
        input
    };
    let inner_cipher = {
        let mut bytes = inner_plain;
        chacha20_xor_with_counter(
            keys2[..32].try_into().expect("fixed key"),
            1,
            keys2[32..44].try_into().expect("fixed nonce"),
            &mut bytes,
        );
        bytes
    };
    keys2.zeroize();
    // Layer 1 plaintext = flag || authData || innerSalt || innerCipher.
    let mut outer_plain = Vec::with_capacity(1 + auth_extra + 32 + inner_cipher.len());
    outer_plain.push(layer1_flag);
    match auth {
        AuthMethod::None => {}
        AuthMethod::Dh(keys) => {
            let ephemeral = X25519Private::from_bytes(&randomness.ephemeral);
            let epk = ephemeral.public_key();
            outer_plain.extend_from_slice(epk.as_bytes());
            outer_plain.extend_from_slice(&(client_count as u16).to_be_bytes());
            for key in keys {
                let shared = ephemeral
                    .diffie_hellman(&X25519Public::from_bytes(*key))
                    .ok_or(EncryptedError::AuthFailed)?;
                let mut auth_input = [0u8; 100];
                auth_input[..32].copy_from_slice(shared.as_bytes());
                auth_input[32..64].copy_from_slice(key);
                auth_input[64..96].copy_from_slice(&subcredential);
                auth_input[96..].copy_from_slice(&published_secs.to_be_bytes());
                let mut okm = [0u8; 64];
                hkdf_sha256(epk.as_bytes(), &auth_input, b"ELS2_XCA", &mut okm)
                    .map_err(|_| EncryptedError::Crypto)?;
                outer_plain.extend_from_slice(&okm[44..52]);
                let mut cookie = randomness.auth_cookie;
                chacha20_xor_with_counter(
                    okm[..32].try_into().expect("fixed key"),
                    1,
                    okm[32..44].try_into().expect("fixed nonce"),
                    &mut cookie,
                );
                outer_plain.extend_from_slice(&cookie);
            }
        }
        AuthMethod::Psk(keys) => {
            outer_plain.extend_from_slice(&randomness.auth_salt);
            outer_plain.extend_from_slice(&(client_count as u16).to_be_bytes());
            for key in keys {
                let mut auth_input = [0u8; 68];
                auth_input[..32].copy_from_slice(key);
                auth_input[32..64].copy_from_slice(&subcredential);
                auth_input[64..].copy_from_slice(&published_secs.to_be_bytes());
                let mut okm = [0u8; 64];
                hkdf_sha256(&randomness.auth_salt, &auth_input, b"ELS2PSKA", &mut okm)
                    .map_err(|_| EncryptedError::Crypto)?;
                outer_plain.extend_from_slice(&okm[44..52]);
                let mut cookie = randomness.auth_cookie;
                chacha20_xor_with_counter(
                    okm[..32].try_into().expect("fixed key"),
                    1,
                    okm[32..44].try_into().expect("fixed nonce"),
                    &mut cookie,
                );
                outer_plain.extend_from_slice(&cookie);
            }
        }
    }
    drop(inner_input);
    outer_plain.extend_from_slice(&randomness.inner_salt);
    outer_plain.extend_from_slice(&inner_cipher);
    let mut keys1 = [0u8; 64];
    hkdf_sha256(
        &randomness.outer_salt,
        &outer_input,
        b"ELS2_L1K",
        &mut keys1,
    )
    .map_err(|_| EncryptedError::Crypto)?;
    let mut outer_cipher = outer_plain;
    chacha20_xor_with_counter(
        keys1[..32].try_into().expect("fixed key"),
        1,
        keys1[32..44].try_into().expect("fixed nonce"),
        &mut outer_cipher,
    );
    keys1.zeroize();
    let mut ciphertext = Vec::with_capacity(32 + outer_cipher.len());
    ciphertext.extend_from_slice(&randomness.outer_salt);
    ciphertext.extend_from_slice(&outer_cipher);
    if ciphertext.len() > usize::from(u16::MAX) {
        return Err(Error::Oversized);
    }
    // Outer expiration capped at next UTC midnight, like i2pd.
    let next_midnight = (published.seconds() / 86_400 + 1) * 86_400;
    let inner_expiry = if inner_store_type == META {
        MetaLeaseSet::parse(inner_body)?.expires().seconds()
    } else {
        LeaseSet::parse(STANDARD, inner_body)?
            .record_expiry()
            .seconds()
    };
    let expiry = inner_expiry.min(next_midnight);
    let duration = expiry.saturating_sub(published.seconds());
    let duration = u16::try_from(duration).map_err(|_| Error::InvalidLifetime)?;
    let mut body = Vec::with_capacity(2 + 32 + 8 + 2 + ciphertext.len() + 64);
    body.extend_from_slice(&11u16.to_be_bytes());
    body.extend_from_slice(&blinded_public);
    body.extend_from_slice(&published_secs.to_be_bytes());
    body.extend_from_slice(&duration.to_be_bytes());
    let flags = if offline_delegation.is_some() {
        OFFLINE
    } else {
        0
    };
    body.extend_from_slice(&flags.to_be_bytes());
    if let Some(delegation) = offline_delegation {
        body.extend_from_slice(delegation);
    }
    body.extend_from_slice(&(ciphertext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ciphertext);
    let mut signed = Vec::with_capacity(1 + body.len() + 64);
    signed.push(ENCRYPTED);
    signed.extend_from_slice(&body);
    let signature = if let Some(signer) = signer {
        signer.sign(&signed).map_err(|_| EncryptedError::Crypto)?
    } else {
        offline
            .ok_or(Error::InvalidDelegation)?
            .sign(&signed)
            .map_err(|_| Error::InvalidDelegation)?
    };
    body.extend_from_slice(&signature);
    if body.len() > MAX_RECORD_LEN {
        return Err(Error::Oversized);
    }
    Ok(body)
}
