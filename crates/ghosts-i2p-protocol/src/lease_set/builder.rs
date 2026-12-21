//! Signed standard LeaseSet2, single X25519 key and online Ed25519 signer.
use super::{Error, Lease, MAX_LEASES, MAX_WINDOW_MS, OFFLINE, STANDARD, UNPUBLISHED};
use crate::identity::{KeyRole, OfflineSigningMaterial, PrivateKeys, SigningKeyType};
use ghosts_i2p_core::time::Timestamp;
use ghosts_i2p_crypto::modern::x25519::X25519Private;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Publication {
    Public,
    Unpublished,
}

/// Empty leases explicitly withdraw the set. All times must be representable
/// exactly in seconds. The destination's opaque slot is not its encryption key.
pub fn build_standard(
    identity: &PrivateKeys,
    encryption: &X25519Private,
    published: Timestamp,
    publication: Publication,
    leases: &[Lease],
) -> Result<Vec<u8>, Error> {
    if identity.role() != KeyRole::Destination {
        return Err(Error::WrongRole);
    }
    if leases.len() > usize::from(MAX_LEASES) {
        return Err(Error::LeaseCount);
    }
    let start = wire_time(published)?;
    let mut last = start;
    for (i, lease) in leases.iter().enumerate() {
        let end = wire_time(lease.expires)?;
        if end <= start || u64::from(end - start) * 1000 > MAX_WINDOW_MS {
            return Err(Error::InvalidLifetime);
        }
        if lease.gateway.as_bytes() == &[0; 32] || lease.tunnel.value() == 0 {
            return Err(Error::InvalidLease);
        }
        if leases[..i]
            .iter()
            .any(|other| other.gateway == lease.gateway && other.tunnel == lease.tunnel)
        {
            return Err(Error::DuplicateLease);
        }
        last = last.max(end);
    }
    let flags = match publication {
        Publication::Public => 0,
        Publication::Unpublished => UNPUBLISHED,
    };
    let mut out = Vec::with_capacity(1 + 391 + 8 + 2 + 37 + 1 + 40 * leases.len() + 64);
    out.push(STANDARD);
    out.extend_from_slice(&identity.identity().to_bytes());
    out.extend_from_slice(&start.to_be_bytes());
    out.extend_from_slice(&((last - start) as u16).to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&[0, 0, 1, 0, 4, 0, 32]); // empty properties, one type 4 key
    out.extend_from_slice(encryption.public_key().as_bytes());
    out.push(leases.len() as u8);
    for lease in leases {
        out.extend_from_slice(lease.gateway.as_bytes());
        out.extend_from_slice(&lease.tunnel.value().to_be_bytes());
        out.extend_from_slice(&wire_time(lease.expires)?.to_be_bytes());
    }
    out.extend_from_slice(&identity.sign(&out));
    out.remove(0); // DatabaseStore carries the signed type separately.
    Ok(out)
}

/// Build a standard LeaseSet2 signed by an offline transient key whose
/// delegation is signed by the master destination identity.
pub fn build_standard_offline(
    identity: &PrivateKeys,
    encryption: &X25519Private,
    published: Timestamp,
    publication: Publication,
    leases: &[Lease],
    signing: &OfflineSigningMaterial,
) -> Result<Vec<u8>, Error> {
    if identity.role() != KeyRole::Destination {
        return Err(Error::WrongRole);
    }
    if signing.transient_type != SigningKeyType::EdDsaSha512Ed25519
        || signing.offline_signature.len() != 38 + 64
    {
        return Err(Error::InvalidDelegation);
    }
    if leases.len() > usize::from(MAX_LEASES) {
        return Err(Error::LeaseCount);
    }
    let start = wire_time(published)?;
    let _ = wire_time(signing.expires)?;
    let mut last = start;
    for (i, lease) in leases.iter().enumerate() {
        let end = wire_time(lease.expires)?;
        if end <= start || u64::from(end - start) * 1000 > MAX_WINDOW_MS {
            return Err(Error::InvalidLifetime);
        }
        if lease.gateway.as_bytes() == &[0; 32] || lease.tunnel.value() == 0 {
            return Err(Error::InvalidLease);
        }
        if leases[..i]
            .iter()
            .any(|other| other.gateway == lease.gateway && other.tunnel == lease.tunnel)
        {
            return Err(Error::DuplicateLease);
        }
        last = last.max(end);
    }
    let expires_secs =
        u32::try_from(signing.expires.seconds()).map_err(|_| Error::InvalidDelegation)?;
    if signing.expires.seconds() < u64::from(last)
        || signing.offline_signature[..4] != expires_secs.to_be_bytes()
        || signing.offline_signature[4..6] != 7u16.to_be_bytes()
        || signing.offline_signature[6..38] != signing.transient_public
    {
        return Err(Error::InvalidDelegation);
    }
    if !identity.identity().verify(
        &signing.offline_signature[..38],
        &signing.offline_signature[38..],
    )? {
        return Err(Error::InvalidDelegation);
    }
    let flags = OFFLINE
        | match publication {
            Publication::Public => 0,
            Publication::Unpublished => UNPUBLISHED,
        };
    let mut out = Vec::with_capacity(
        1 + 391 + 8 + 2 + signing.offline_signature.len() + 37 + 1 + 40 * leases.len() + 64,
    );
    out.push(STANDARD);
    out.extend_from_slice(&identity.identity().to_bytes());
    out.extend_from_slice(&start.to_be_bytes());
    out.extend_from_slice(&((last - start) as u16).to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&signing.offline_signature);
    out.extend_from_slice(&[0, 0, 1, 0, 4, 0, 32]);
    out.extend_from_slice(encryption.public_key().as_bytes());
    out.push(leases.len() as u8);
    for lease in leases {
        out.extend_from_slice(lease.gateway.as_bytes());
        out.extend_from_slice(&lease.tunnel.value().to_be_bytes());
        out.extend_from_slice(&wire_time(lease.expires)?.to_be_bytes());
    }
    let signature = signing.sign(&out).map_err(|_| Error::InvalidDelegation)?;
    out.extend_from_slice(&signature);
    out.remove(0);
    Ok(out)
}

fn wire_time(t: Timestamp) -> Result<u32, Error> {
    if !t.millis().is_multiple_of(1000) {
        return Err(Error::TimestampRange);
    }
    u32::try_from(t.seconds()).map_err(|_| Error::TimestampRange)
}
