//! Offline LeaseSet (type 1) and standard LeaseSet2 (type 3) envelopes.
//! The input excludes the DatabaseStore type. Only LS2 signs that prefix.
mod builder;
mod encrypted;
use crate::{
    identity::{CryptoKeyType, IdentityError, IdentityEx, SigningKeyType},
    mapping::{self, Options},
};
pub use builder::{Publication, build_standard, build_standard_offline};
pub use encrypted::{
    AuthMethod, ClientSecret, DecryptedLeaseSet, EncryptedLeaseSet, build_encrypted,
    build_encrypted_offline,
};
use ghosts_i2p_core::{
    time::Timestamp,
    wire::{ByteCursor, RouterHash, TruncatedInput, TunnelId},
};
use ghosts_i2p_crypto::modern::ed25519::Ed25519Public;
use ghosts_i2p_crypto::modern::reddsa::RedDsaPublic;
use std::time::Duration;

pub const LEGACY: u8 = 1;
pub const STANDARD: u8 = 3;
pub const ENCRYPTED: u8 = 5;
pub const META: u8 = 7;
pub const MAX_META_ENTRIES: u8 = 16;
pub const MAX_RECORD_LEN: usize = 4096;
pub const MAX_LEASES: u8 = 16;
/// i2pd `LEASE_ENDDATE_THRESHOLD` (51 seconds): a lease stops being selected for
/// new connections this long before its wire end and stays usable, as a
/// fallback, this long after it. See `LeaseSet.cpp` `UpdateLease` and
/// `GetNonExpiredLeases`.
pub const LEASE_ENDDATE_THRESHOLD: Duration = Duration::from_millis(51_000);
const MAX_WINDOW_MS: u64 = 720_000;
const OFFLINE: u16 = 1;
const UNPUBLISHED: u16 = 2;
const ENCRYPTED_PUBLICATION: u16 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseSetError {
    UnsupportedStoreType(u8),
    Oversized,
    Truncated,
    TrailingBytes,
    Identity(IdentityError),
    InvalidCertificate,
    Flags,
    Properties,
    KeyCount,
    KeyLength,
    DuplicateKey,
    LeaseCount,
    DuplicateLease,
    InvalidLease,
    InvalidSignature,
    InvalidDelegation,
    ExpiredDelegation,
    Expired,
    Future,
    InvalidLifetime,
    WrongRole,
    TimestampRange,
    Entropy,
    Encrypted(encrypted::EncryptedError),
}
use LeaseSetError as Error;
impl From<TruncatedInput> for Error {
    fn from(_: TruncatedInput) -> Self {
        Self::Truncated
    }
}
impl From<IdentityError> for Error {
    fn from(e: IdentityError) -> Self {
        Self::Identity(e)
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LeaseSet: {self:?}")
    }
}
impl std::error::Error for Error {}

pub struct Lease {
    pub gateway: RouterHash,
    pub tunnel: TunnelId,
    pub expires: Timestamp,
}

/// Unknown and hybrid types are preserved for inspection only.
pub struct EncryptionKey<'a> {
    pub kind: CryptoKeyType,
    pub bytes: &'a [u8],
}

struct Delegation<'a> {
    expires: Timestamp,
    signed: &'a [u8],
    signature: &'a [u8],
    transient: [u8; 32],
    transient_type: SigningKeyType,
}

struct Header<'a> {
    published: Timestamp,
    flags: u16,
    delegation: Option<Delegation<'a>>,
    properties: Options<'a>,
}

/// Parsed but unauthenticated. Check the signed envelope before using leases.
pub struct LeaseSet<'a> {
    identity: IdentityEx,
    header: Option<Header<'a>>,
    keys: Vec<EncryptionKey<'a>>,
    leases: Vec<Lease>,
    expires: Timestamp,
    body: &'a [u8],
    signature: &'a [u8],
    raw: &'a [u8],
}

/// A zero-lease, zero-duration LS2 is a signed withdrawal, never a route.
pub enum Verified<'s> {
    Withdrawal,
    Active(Vec<&'s Lease>),
}

/// Threshold in milliseconds, saturating on an impossibly wide duration.
fn threshold_millis() -> u64 {
    u64::try_from(LEASE_ENDDATE_THRESHOLD.as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn seconds(n: u32) -> Timestamp {
    Timestamp::from_millis(u64::from(n) * 1000)
}

pub(crate) fn verify_signing_key(
    kind: SigningKeyType,
    key: &[u8; 32],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, Error> {
    let signature: [u8; 64] = signature.try_into().map_err(|_| Error::InvalidSignature)?;
    match kind {
        SigningKeyType::EdDsaSha512Ed25519 => {
            let public = Ed25519Public::from_bytes(key).map_err(|_| Error::InvalidSignature)?;
            Ok(public.verify_strict(message, &signature))
        }
        SigningKeyType::EdDsaSha512Ed25519Ph => {
            let public = Ed25519Public::from_bytes(key).map_err(|_| Error::InvalidSignature)?;
            Ok(public.verify_ph_strict(message, &signature))
        }
        SigningKeyType::RedDsaSha512Ed25519 => {
            let public = RedDsaPublic::from_bytes(key).map_err(|_| Error::InvalidSignature)?;
            Ok(public.verify(message, &signature))
        }
        other => Err(IdentityError::UnsupportedSigningKeyType(other.as_u16()).into()),
    }
}

fn delegation<'a>(
    cursor: &mut ByteCursor<'a>,
    tail: &'a [u8],
    identity: &IdentityEx,
) -> Result<Delegation<'a>, Error> {
    let start = cursor.position();
    let expires = seconds(cursor.read_u32_be()?);
    let kind = SigningKeyType::from_u16(cursor.read_u16_be()?);
    if !matches!(
        kind,
        SigningKeyType::EdDsaSha512Ed25519
            | SigningKeyType::EdDsaSha512Ed25519Ph
            | SigningKeyType::RedDsaSha512Ed25519
    ) {
        return Err(IdentityError::UnsupportedSigningKeyType(kind.as_u16()).into());
    }
    let transient: [u8; 32] = cursor.read_array()?;
    let signed = &tail[start..cursor.position()];
    let signature = cursor.read_bytes(identity.signature_len()?)?;
    Ok(Delegation {
        expires,
        signed,
        signature,
        transient,
        transient_type: kind,
    })
}

fn key_sections<'a>(cursor: &mut ByteCursor<'a>) -> Result<Vec<EncryptionKey<'a>>, Error> {
    let count = cursor.read_u8()?;
    if count == 0 {
        return Err(Error::KeyCount);
    }
    let mut keys = Vec::new();
    for _ in 0..count {
        let raw = cursor.read_u16_be()?;
        let kind = CryptoKeyType::from_u16(raw);
        let len = usize::from(cursor.read_u16_be()?);
        let valid = match raw {
            0 | 1 => len == 256,
            4..=7 => len == 32,
            _ => len > 0,
        };
        if !valid {
            return Err(Error::KeyLength);
        }
        if keys.iter().any(|k: &EncryptionKey| k.kind == kind) {
            return Err(Error::DuplicateKey);
        }
        keys.push(EncryptionKey {
            kind,
            bytes: cursor.read_bytes(len)?,
        });
    }
    Ok(keys)
}

impl<'a> LeaseSet<'a> {
    pub fn parse(store_type: u8, bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD_LEN {
            return Err(Error::Oversized);
        }
        if !matches!(store_type, LEGACY | STANDARD) {
            return Err(Error::UnsupportedStoreType(store_type));
        }
        let (identity, used) = IdentityEx::from_bytes(bytes)?;
        if !identity.has_valid_key_layout()? {
            return Err(Error::InvalidCertificate);
        }
        let tail = &bytes[used..];
        let mut cursor = ByteCursor::new(tail);
        let mut expires = Timestamp::from_millis(0);
        let (header, keys) = if store_type == LEGACY {
            let bytes = cursor.read_bytes(256)?;
            let signing = identity.signing_key_type();
            let unused = signing
                .public_key_len()
                .ok_or(IdentityError::UnknownSigningKeyLength(signing.as_u16()))?;
            cursor.read_bytes(unused)?;
            (
                None,
                vec![EncryptionKey {
                    kind: CryptoKeyType::ElGamal,
                    bytes,
                }],
            )
        } else {
            let published = seconds(cursor.read_u32_be()?);
            let duration = u64::from(cursor.read_u16_be()?) * 1000;
            expires = Timestamp::from_millis(published.millis() + duration);
            let flags = cursor.read_u16_be()?;
            if flags & !(OFFLINE | UNPUBLISHED | ENCRYPTED_PUBLICATION) != 0
                || (flags & UNPUBLISHED != 0 && flags & ENCRYPTED_PUBLICATION != 0)
            {
                return Err(Error::Flags);
            }
            let delegation = if flags & OFFLINE != 0 {
                Some(delegation(&mut cursor, tail, &identity)?)
            } else {
                None
            };
            let properties = mapping::mapping(&mut cursor).map_err(|_| Error::Properties)?;
            (
                Some(Header {
                    published,
                    flags,
                    delegation,
                    properties,
                }),
                key_sections(&mut cursor)?,
            )
        };
        let count = cursor.read_u8()?;
        if count > MAX_LEASES || (count == 0 && header.is_none()) {
            return Err(Error::LeaseCount);
        }
        if let Some(h) = &header
            && (count == 0) != (expires == h.published)
        {
            return Err(Error::InvalidLifetime);
        }
        let mut leases = Vec::with_capacity(count.into());
        for _ in 0..count {
            let gateway = RouterHash::from_bytes(cursor.read_array()?);
            let tunnel = TunnelId::new(cursor.read_u32_be()?);
            let end = if header.is_some() {
                seconds(cursor.read_u32_be()?)
            } else {
                let value = Timestamp::from_millis(cursor.read_u64_be()?);
                expires = expires.max(value);
                value
            };
            if tunnel.value() == 0 || gateway.as_bytes() == &[0; 32] {
                return Err(Error::InvalidLease);
            }
            if leases
                .iter()
                .any(|l: &Lease| l.gateway == gateway && l.tunnel == tunnel)
            {
                return Err(Error::DuplicateLease);
            }
            leases.push(Lease {
                gateway,
                tunnel,
                expires: end,
            });
        }
        let body = &bytes[..used + cursor.position()];
        let signature_len = if header.as_ref().is_some_and(|h| h.delegation.is_some()) {
            64
        } else {
            identity.signature_len()?
        };
        let signature = cursor.read_bytes(signature_len)?;
        cursor.finish().map_err(|_| Error::TrailingBytes)?;
        Ok(Self {
            identity,
            header,
            keys,
            leases,
            expires,
            body,
            signature,
            raw: bytes,
        })
    }

    pub fn raw_bytes(&self) -> &'a [u8] {
        self.raw
    }

    pub fn identity(&self) -> &IdentityEx {
        &self.identity
    }
    pub fn published(&self) -> Option<Timestamp> {
        self.header.as_ref().map(|h| h.published)
    }
    pub fn expires(&self) -> Timestamp {
        self.expires
    }
    pub fn flags(&self) -> Option<u16> {
        self.header.as_ref().map(|h| h.flags)
    }
    pub fn properties(&self) -> Option<&Options<'a>> {
        self.header.as_ref().map(|h| &h.properties)
    }
    pub fn encryption_keys(&self) -> &[EncryptionKey<'a>] {
        &self.keys
    }
    pub fn leases(&self) -> &[Lease] {
        &self.leases
    }

    /// Deadline used by i2pd's `IsExpired`. A legacy (type 1) record has no signed
    /// record expiry, so the reference uses the longest lease end plus
    /// [`LEASE_ENDDATE_THRESHOLD`]. Standard LS2 uses its signed
    /// published+duration.
    pub fn record_expiry(&self) -> Timestamp {
        if self.header.is_some() {
            return self.expires;
        }
        Timestamp::from_millis(self.expires.millis().saturating_add(threshold_millis()))
    }

    /// Mirrors `GetNonExpiredLeases(withThreshold)`: a strict comparison against
    /// the lease end shifted 51 seconds later (fallback) or earlier (preferred).
    /// Results are ordered like the reference's `std::set<LeaseCmp>` (tunnel ID,
    /// then gateway), not wire order. Never used for signature checks.
    pub fn non_expired_leases(&self, now: Timestamp, with_threshold: bool) -> Vec<&Lease> {
        let mut leases: Vec<&Lease> = self
            .leases
            .iter()
            .filter(|lease| {
                let end = if with_threshold {
                    lease.expires.millis().saturating_add(threshold_millis())
                } else {
                    lease.expires.millis().saturating_sub(threshold_millis())
                };
                now.millis() < end
            })
            .collect();
        leases.sort_by_key(|lease| (lease.tunnel.value(), lease.gateway.as_bytes()));
        leases
    }

    /// Mirrors `HasExpiredLeases` over `m_Leases`: a lease that is still inside
    /// the fallback window but has passed its wire end. Leases already outside
    /// the window were dropped by the reference's parser and are not reported.
    pub fn has_expired_leases(&self, now: Timestamp) -> bool {
        self.leases.iter().any(|lease| {
            now < Timestamp::from_millis(lease.expires.millis().saturating_add(threshold_millis()))
                && now >= lease.expires
        })
    }

    /// Mirrors `ExpiresSoon(delta, 0)` against [`record_expiry`](Self::record_expiry).
    /// The reference default `delta` is five seconds; callers pass their own.
    pub fn expires_soon(&self, now: Timestamp, within: Duration) -> bool {
        let expiry = self.record_expiry().millis();
        if now.millis() >= expiry {
            return true;
        }
        expiry - now.millis() <= u64::try_from(within.as_millis()).unwrap_or(u64::MAX)
    }

    fn verify_signature(&self, now: Timestamp) -> Result<(), Error> {
        let valid = if let Some(h) = &self.header {
            let mut signed = Vec::with_capacity(1 + self.body.len());
            signed.push(STANDARD);
            signed.extend_from_slice(self.body);
            if let Some(d) = &h.delegation {
                if d.expires <= now || d.expires < self.expires {
                    return Err(Error::ExpiredDelegation);
                }
                if !self.identity.verify(d.signed, d.signature)? {
                    return Err(Error::InvalidDelegation);
                }
                verify_signing_key(d.transient_type, &d.transient, &signed, self.signature)?
            } else {
                self.identity.verify(&signed, self.signature)?
            }
        } else {
            self.identity.verify(self.body, self.signature)?
        };
        if !valid {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }

    /// Checks wire signatures and freshness only. No key negotiation, storage,
    /// publication authorization or routing side effects. Leases within the
    /// 51-second fallback window are still returned; the preferred set comes from
    /// [`non_expired_leases(now, false)`](Self::non_expired_leases).
    pub fn verify(&self, now: Timestamp, future_skew: Duration) -> Result<Verified<'_>, Error> {
        if let Some(h) = &self.header {
            let ahead = h.published.millis().saturating_sub(now.millis());
            if ahead > MAX_WINDOW_MS || Duration::from_millis(ahead) > future_skew {
                return Err(Error::Future);
            }
            if now.millis().saturating_sub(h.published.millis()) > MAX_WINDOW_MS {
                return Err(Error::Expired);
            }
            if self.expires.millis() - h.published.millis() > MAX_WINDOW_MS {
                return Err(Error::InvalidLifetime);
            }
        }
        if self.leases.is_empty() {
            self.verify_signature(now)?;
            return Ok(Verified::Withdrawal);
        }
        // `IsExpired` is `ts > m_ExpirationTime`, so equality is still usable.
        if now.millis() > self.record_expiry().millis() {
            return Err(Error::Expired);
        }
        // Bound the window by the longest lease end, not the threshold-extended
        // record expiry, so grace never accepts a far-future legacy record.
        if self.expires.millis().saturating_sub(now.millis()) > MAX_WINDOW_MS {
            return Err(Error::Future);
        }
        if self.leases.iter().any(|l| l.expires > self.expires) {
            return Err(Error::InvalidLifetime);
        }
        // Active is the threshold-inclusive fallback set, matching what i2pd can
        // still route through. Callers wanting the preferred (early-retired) set
        // use `non_expired_leases(now, false)`.
        let live = self.non_expired_leases(now, true);
        if live.is_empty() {
            return Err(Error::Expired);
        }
        self.verify_signature(now)?;
        Ok(Verified::Active(live))
    }
}

/// Parsed but unauthenticated MetaLeaseSet2 (store type 7).
///
/// A MetaLeaseSet2 carries destination/LeaseSet hashes instead of leases. It is
/// allowed inside an encrypted LeaseSet2 and has the standard LS2 header
/// (identity, published/expires/flags, optional offline delegation, properties)
/// followed by up to [`MAX_META_ENTRIES`] 32-byte entry hashes and a signature.
pub struct MetaLeaseSet<'a> {
    identity: IdentityEx,
    header: Header<'a>,
    entries: Vec<RouterHash>,
    expires: Timestamp,
    body: &'a [u8],
    signature: &'a [u8],
    raw: &'a [u8],
}

impl<'a> MetaLeaseSet<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD_LEN {
            return Err(Error::Oversized);
        }
        let (identity, used) = IdentityEx::from_bytes(bytes)?;
        if !identity.has_valid_key_layout()? {
            return Err(Error::InvalidCertificate);
        }
        let tail = &bytes[used..];
        let mut cursor = ByteCursor::new(tail);
        let header_start = cursor.position();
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
            Some(delegation(&mut cursor, tail, &identity)?)
        } else {
            None
        };
        let properties = mapping::mapping(&mut cursor).map_err(|_| Error::Properties)?;
        let count = cursor.read_u8()?;
        if count > MAX_META_ENTRIES {
            return Err(Error::LeaseCount);
        }
        if (count == 0) != (expires == published) {
            return Err(Error::InvalidLifetime);
        }
        let mut entries = Vec::with_capacity(count.into());
        for _ in 0..count {
            let entry = RouterHash::from_bytes(cursor.read_array()?);
            if entry.as_bytes() == &[0; 32] || entries.contains(&entry) {
                return Err(Error::InvalidLease);
            }
            entries.push(entry);
        }
        let _ = header_start;
        let header = Header {
            published,
            flags,
            delegation,
            properties,
        };
        let body = &bytes[..used + cursor.position()];
        let signature_len = if header.delegation.is_some() {
            64
        } else {
            identity.signature_len()?
        };
        let signature = cursor.read_bytes(signature_len)?;
        cursor.finish().map_err(|_| Error::TrailingBytes)?;
        Ok(Self {
            identity,
            header,
            entries,
            expires,
            body,
            signature,
            raw: bytes,
        })
    }

    pub fn identity(&self) -> &IdentityEx {
        &self.identity
    }
    pub fn published(&self) -> Timestamp {
        self.header.published
    }
    pub fn expires(&self) -> Timestamp {
        self.expires
    }
    pub fn flags(&self) -> u16 {
        self.header.flags
    }
    pub fn properties(&self) -> &Options<'a> {
        &self.header.properties
    }
    pub fn entries(&self) -> &[RouterHash] {
        &self.entries
    }
    pub fn raw_bytes(&self) -> &'a [u8] {
        self.raw
    }

    pub fn verify(&self, now: Timestamp, future_skew: Duration) -> Result<(), Error> {
        let ahead = self.header.published.millis().saturating_sub(now.millis());
        if ahead > MAX_WINDOW_MS || Duration::from_millis(ahead) > future_skew {
            return Err(Error::Future);
        }
        if now.millis().saturating_sub(self.header.published.millis()) > MAX_WINDOW_MS {
            return Err(Error::Expired);
        }
        if self
            .expires
            .millis()
            .saturating_sub(self.header.published.millis())
            > MAX_WINDOW_MS
        {
            return Err(Error::InvalidLifetime);
        }
        let mut signed = Vec::with_capacity(1 + self.body.len());
        signed.push(META);
        signed.extend_from_slice(self.body);
        let valid = if let Some(d) = &self.header.delegation {
            if d.expires <= now || d.expires < self.expires {
                return Err(Error::ExpiredDelegation);
            }
            if !self.identity.verify(d.signed, d.signature)? {
                return Err(Error::InvalidDelegation);
            }
            verify_signing_key(d.transient_type, &d.transient, &signed, self.signature)?
        } else {
            self.identity.verify(&signed, self.signature)?
        };
        if !valid {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }
}
