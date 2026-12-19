//! Bounded, untrusted RouterInfo records. Parsing never admits a peer to NetDb.
mod address;
mod builder;
pub use address::{AddressCaps, AddressError, CheckedAddress, Introducer, TransportKeys};
pub use builder::{
    BuildAddress, BuildError, build_router_info, build_router_info_with_caps,
    build_router_info_with_reserved_policy, build_unpublished,
};

use crate::identity::{CryptoKeyType, IdentityError, IdentityEx};
use crate::mapping::{mapping, string};
use ghosts_core::{
    time::Timestamp,
    wire::{ByteCursor, Hash32, TruncatedInput},
};
use std::time::Duration;

pub const MAX_RECORD_LEN: usize = 3072;
pub use crate::mapping::Options;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterInfoError {
    Oversized,
    Truncated,
    Identity(IdentityError),
    InvalidCertificate,
    InvalidString,
    InvalidMapping,
    DuplicateOption,
    TrailingBytes,
    WrongNetwork,
    Expired,
    Future,
    InvalidSignature,
}
impl From<TruncatedInput> for RouterInfoError {
    fn from(_: TruncatedInput) -> Self {
        Self::Truncated
    }
}
impl From<IdentityError> for RouterInfoError {
    fn from(e: IdentityError) -> Self {
        Self::Identity(e)
    }
}
impl std::fmt::Display for RouterInfoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RouterInfo: {self:?}")
    }
}
impl std::error::Error for RouterInfoError {}
use RouterInfoError as Error;

impl From<crate::mapping::Error> for Error {
    fn from(e: crate::mapping::Error) -> Self {
        use crate::mapping::Error::*;
        match e {
            Truncated => Self::Truncated,
            InvalidString => Self::InvalidString,
            InvalidMapping => Self::InvalidMapping,
            DuplicateOption => Self::DuplicateOption,
        }
    }
}

/// Wire style only. Even recognized names require transport-specific validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport<'a> {
    Ntcp2,
    Ssu2,
    Unknown(&'a str),
}

pub struct Address<'a> {
    pub cost: u8,
    pub expires: Timestamp,
    pub transport: Transport<'a>,
    pub options: Options<'a>,
}

pub struct RouterInfo<'a> {
    identity: IdentityEx,
    published: Timestamp,
    addresses: Vec<Address<'a>>,
    peers: Vec<Hash32>,
    options: Options<'a>,
    signed: &'a [u8],
    signature: &'a [u8],
}

impl<'a> RouterInfo<'a> {
    /// Parse one complete serialized record, retaining the exact signed prefix.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD_LEN {
            return Err(Error::Oversized);
        }
        let (identity, used) = IdentityEx::from_bytes(bytes)?;
        if !identity.has_valid_key_layout()? {
            return Err(Error::InvalidCertificate);
        }
        let mut cursor = ByteCursor::new(&bytes[used..]);
        let published = Timestamp::from_millis(cursor.read_u64_be()?);
        let mut addresses = Vec::new();
        for _ in 0..cursor.read_u8()? {
            let cost = cursor.read_u8()?;
            let expires = Timestamp::from_millis(cursor.read_u64_be()?);
            let transport = match string(&mut cursor)? {
                "" => return Err(Error::InvalidString),
                "NTCP2" => Transport::Ntcp2,
                "SSU2" => Transport::Ssu2,
                other => Transport::Unknown(other),
            };
            addresses.push(Address {
                cost,
                expires,
                transport,
                options: mapping(&mut cursor)?,
            });
        }
        let mut peers = Vec::new();
        for _ in 0..cursor.read_u8()? {
            peers.push(cursor.read_fixed()?);
        }
        let options = mapping(&mut cursor)?;
        let signed = &bytes[..used + cursor.position()];
        let signature = cursor.read_bytes(identity.signature_len()?)?;
        cursor.finish().map_err(|_| Error::TrailingBytes)?;
        Ok(Self {
            identity,
            published,
            addresses,
            peers,
            options,
            signed,
            signature,
        })
    }

    pub fn identity(&self) -> &IdentityEx {
        &self.identity
    }
    pub fn published(&self) -> Timestamp {
        self.published
    }
    pub fn addresses(&self) -> &[Address<'a>] {
        &self.addresses
    }
    pub fn peers(&self) -> &[Hash32] {
        &self.peers
    }
    pub fn options(&self) -> &Options<'a> {
        &self.options
    }
    pub fn capabilities(&self) -> Option<&'a str> {
        self.options.get("caps").copied()
    }
    /// Raw router-family claim property. Membership is only established after
    /// certificate/signature verification by the caller.
    pub fn family(&self) -> Option<&'a str> {
        self.options.get("family").copied()
    }
    /// Base64 family certificate signature property.
    pub fn family_signature(&self) -> Option<&'a str> {
        self.options.get("family.sig").copied()
    }
    pub fn signed_bytes(&self) -> &'a [u8] {
        self.signed
    }
    pub fn signature(&self) -> &'a [u8] {
        self.signature
    }

    /// The router identity's long-term X25519 encryption key for ECIES-X25519
    /// tunnel builds and router garlic. This is the identity key, not the
    /// per-transport address static key (`s`).
    pub fn x25519_encryption_key(&self) -> Option<[u8; 32]> {
        if self.identity.crypto_key_type() != CryptoKeyType::EciesX25519Aead {
            return None;
        }
        let key: [u8; 32] = self.identity.standard().encryption_public_key()[..32]
            .try_into()
            .ok()?;
        (key != [0; 32] && key[31] & 0x80 == 0).then_some(key)
    }

    /// Check only network, inclusive publication window and signature. Does not
    /// validate addresses, transport keys, reachability or database eligibility.
    pub fn verify_envelope(
        &self,
        network: u8,
        now: Timestamp,
        max_age: Duration,
        future_skew: Duration,
    ) -> Result<(), Error> {
        if self.options.get("netId").copied() != Some(network.to_string().as_str()) {
            return Err(Error::WrongNetwork);
        }
        let published = self.published.millis();
        if Duration::from_millis(now.millis().saturating_sub(published)) > max_age {
            return Err(Error::Expired);
        }
        if Duration::from_millis(published.saturating_sub(now.millis())) > future_skew {
            return Err(Error::Future);
        }
        if !self.identity.verify(self.signed, self.signature)? {
            return Err(Error::InvalidSignature);
        }
        Ok(())
    }
}
