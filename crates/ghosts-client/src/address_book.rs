//! Bounded local hosts, `.b32.i2p` and destination-base64 name resolution.
//! Never performs OS DNS; subscriptions are untrusted and cannot override
//! trusted local entries.
use ghosts_core::{
    encoding::{Limits, base64_decode, base64_decoded_len, parse_destination},
    wire::DestinationHash,
};
use ghosts_crypto::blinding::BlindedPublicKey;
use ghosts_protocol::identity::IdentityEx;
use std::collections::BTreeMap;

pub const MAX_HOSTS: usize = 4096;
pub const MAX_NAME: usize = 255;
pub const MAX_SUBSCRIPTION_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    TooMany,
    InvalidName,
    InvalidDestination,
    Conflict,
    Corrupt,
    Storage(ghosts_core::storage::StorageError),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "address book: {self:?}")
    }
}
impl std::error::Error for Error {}
impl From<ghosts_core::storage::StorageError> for Error {
    fn from(e: ghosts_core::storage::StorageError) -> Self {
        Self::Storage(e)
    }
}

fn normalize(name: &str) -> Result<String, Error> {
    if name.is_empty() || name.len() > MAX_NAME || !name.is_ascii() {
        return Err(Error::InvalidName);
    }
    let lower = name.to_ascii_lowercase();
    if !lower.ends_with(".i2p") || lower.ends_with(".b32.i2p") || lower.starts_with('.') {
        return Err(Error::InvalidName);
    }
    for label in lower.trim_end_matches(".i2p").split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(Error::InvalidName);
        }
    }
    Ok(lower)
}

pub fn decode_destination(text: &str) -> Result<DestinationHash, Error> {
    let input = text.as_bytes();
    if input.is_empty() || input.len() > 1024 {
        return Err(Error::InvalidDestination);
    }
    let limits = Limits {
        input: input.len(),
        output: 1024,
    };
    let len = base64_decoded_len(input, limits).map_err(|_| Error::InvalidDestination)?;
    if !(387..=1024).contains(&len) {
        return Err(Error::InvalidDestination);
    }
    let mut bytes = vec![0u8; len];
    let written =
        base64_decode(input, &mut bytes, limits).map_err(|_| Error::InvalidDestination)?;
    bytes.truncate(written);
    let (identity, used) = IdentityEx::from_bytes(&bytes).map_err(|_| Error::InvalidDestination)?;
    if used != bytes.len() {
        return Err(Error::InvalidDestination);
    }
    Ok(DestinationHash::from_bytes(
        *identity.ident_hash().as_bytes(),
    ))
}

#[derive(Clone, Default)]
pub struct AddressBook {
    local: BTreeMap<String, DestinationHash>,
    subscriptions: BTreeMap<String, DestinationHash>,
}
impl AddressBook {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn insert_local(&mut self, name: &str, destination: &str) -> Result<(), Error> {
        let name = normalize(name)?;
        let hash = decode_destination(destination)?;
        self.insert_into(true, name, hash)
    }
    fn insert_into(
        &mut self,
        trusted: bool,
        name: String,
        hash: DestinationHash,
    ) -> Result<(), Error> {
        if let Some(old) = if trusted {
            self.local.get(&name)
        } else {
            self.subscriptions.get(&name)
        } {
            return if *old == hash {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        if let Some(local) = self.local.get(&name) {
            return if *local == hash {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        }
        if self.local.len() + self.subscriptions.len() >= MAX_HOSTS {
            return Err(Error::TooMany);
        }
        if trusted {
            self.local.insert(name, hash);
        } else {
            self.subscriptions.insert(name, hash);
        }
        Ok(())
    }
    /// Parse bounded hosts text (`name=base64destination`, comments/blank lines).
    pub fn load_text(&mut self, text: &str, trusted: bool) -> Result<usize, Error> {
        if text.len() > MAX_SUBSCRIPTION_BYTES {
            return Err(Error::TooMany);
        }
        let mut next = self.clone();
        let mut added = 0;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, destination) = line.split_once('=').ok_or(Error::InvalidName)?;
            let name = normalize(name)?;
            let hash = decode_destination(destination)?;
            let before = next.local.len() + next.subscriptions.len();
            next.insert_into(trusted, name, hash)?;
            if next.local.len() + next.subscriptions.len() > before {
                added += 1;
            }
        }
        *self = next;
        Ok(added)
    }
    /// Resolve a direct `.b33.i2p` blinded destination name without requiring
    /// a hosts-file entry. The returned descriptor carries the original public
    /// key and client-auth flag used for daily blinded LeaseSet lookups.
    pub fn resolve_b33(&self, name: &str) -> Result<Option<BlindedPublicKey>, Error> {
        if !name.is_ascii()
            || name.is_empty()
            || name.len() > MAX_NAME
            || name
                .bytes()
                .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control())
        {
            return Err(Error::InvalidName);
        }
        let lower = name.to_ascii_lowercase();
        let Some(body) = lower.strip_suffix(".b33.i2p") else {
            return Ok(None);
        };
        if body.len() < 52
            || body.len() > 64
            || !body
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
        {
            return Err(Error::InvalidName);
        }
        BlindedPublicKey::from_b33(body)
            .map(Some)
            .map_err(|_| Error::InvalidName)
    }

    /// Resolve a canonical `.b32.i2p`, trusted local entry, or subscription.
    pub fn resolve(&self, name: &str) -> Result<Option<DestinationHash>, Error> {
        if !name.is_ascii() || name.is_empty() || name.len() > MAX_NAME {
            return Err(Error::InvalidName);
        }
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".b32.i2p") {
            return parse_destination(lower.as_bytes())
                .map(Some)
                .map_err(|_| Error::InvalidName);
        }
        if !lower.ends_with(".i2p")
            || !lower
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        {
            return Err(Error::InvalidName);
        }
        Ok(self
            .local
            .get(&lower)
            .or_else(|| self.subscriptions.get(&lower))
            .copied())
    }
    pub fn remove_local_hash(&mut self, destination: &DestinationHash) -> usize {
        let before = self.local.len();
        self.local.retain(|_, value| value != destination);
        before - self.local.len()
    }
    pub fn local(&self) -> &BTreeMap<String, DestinationHash> {
        &self.local
    }
    pub fn subscriptions(&self) -> &BTreeMap<String, DestinationHash> {
        &self.subscriptions
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod disk {
    use super::*;
    use ghosts_core::{
        storage::{DataDir, RecordKey},
        wire::ByteCursor,
    };
    const KIND: u16 = 0x4101;
    const LIMIT: usize = 8 + MAX_HOSTS * (1 + MAX_NAME + 32);
    fn name() -> RecordKey {
        RecordKey::new("address-book").expect("constant record name")
    }
    impl AddressBook {
        pub fn save(&self, dir: &mut DataDir) -> Result<(), Error> {
            let mut payload = vec![1u8];
            for map in [&self.local, &self.subscriptions] {
                let count = u16::try_from(map.len()).map_err(|_| Error::TooMany)?;
                payload.extend_from_slice(&count.to_be_bytes());
                for (name, hash) in map {
                    payload.push(name.len() as u8);
                    payload.extend_from_slice(name.as_bytes());
                    payload.extend_from_slice(hash.as_bytes());
                }
            }
            dir.write_record(&name(), KIND, &payload, LIMIT)?;
            Ok(())
        }
        pub fn restore(dir: &DataDir) -> Result<Self, Error> {
            let raw = dir.read_record(&name(), KIND, LIMIT)?;
            let mut c = ByteCursor::new(&raw);
            if c.read_u8().map_err(|_| Error::Corrupt)? != 1 {
                return Err(Error::Corrupt);
            }
            let mut book = Self::new();
            for trusted in [true, false] {
                let count = c.read_u16_be().map_err(|_| Error::Corrupt)?;
                for _ in 0..count {
                    let len = usize::from(c.read_u8().map_err(|_| Error::Corrupt)?);
                    let bytes = c.read_bytes(len).map_err(|_| Error::Corrupt)?;
                    let text = std::str::from_utf8(bytes).map_err(|_| Error::Corrupt)?;
                    let name = normalize(text).map_err(|_| Error::Corrupt)?;
                    let hash =
                        DestinationHash::from_bytes(c.read_array().map_err(|_| Error::Corrupt)?);
                    book.insert_into(trusted, name, hash)
                        .map_err(|_| Error::Corrupt)?;
                }
            }
            c.finish().map_err(|_| Error::Corrupt)?;
            Ok(book)
        }
    }
}
