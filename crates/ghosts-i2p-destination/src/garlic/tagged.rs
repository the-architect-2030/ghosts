//! Legacy AES-CBC envelopes with explicit tagged and bootstrap modes.
//! SHA-256 here checks the payload only. This format is not authenticated AEAD.
use super::{Bundle, Clove, Delivery, LegacyClove, LegacyReceiver, encode_with_receipt};
use ghosts_i2p_core::{
    time::{Monotonic, Timestamp},
    wire::{ByteCursor, MessageId, RouterHash, TunnelId},
};
use ghosts_i2p_crypto::{
    ecies_p256,
    legacy_encryption::{self, CIPHERTEXT_LEN, Ciphertext, RECOVERED_LEN},
};
use ghosts_i2p_crypto::{
    modern::rng::{fill_random, random_array},
    symmetric::{
        aes::{aes256_cbc_decrypt, aes256_cbc_encrypt},
        hash::sha256,
    },
};
use ghosts_i2p_protocol::i2np::{Kind, MAX_PAYLOAD, Message, Payload};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;
type Digest = [u8; 32];
const MAX_TAGS: usize = 256;
const MAX_HISTORY: usize = 4096;
const IN: u64 = 960_000_000;
const OUT: u64 = 720_000_000;
const CONFIRM: u64 = 10_000_000;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Time,
    Capacity,
    Unavailable,
    Entropy,
    Length,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "legacy tagged: {self:?}")
    }
}
impl std::error::Error for Error {}
fn end(now: Monotonic, delta: u64) -> Result<Monotonic, Error> {
    now.micros()
        .checked_add(delta)
        .map(Monotonic::from_micros)
        .ok_or(Error::Time)
}
fn iv(hash: &Digest) -> &[u8; 16] {
    hash.first_chunk().expect("SHA-256 prefix")
}
fn advance(last: &mut Monotonic, now: Monotonic) -> Result<(), Error> {
    if now < *last {
        return Err(Error::Time);
    }
    *last = now;
    Ok(())
}
fn check(key: &Key, tag: &Key) -> Result<Digest, Error> {
    if **key == [0; 32] || **tag == [0; 32] {
        return Err(Error::Invalid);
    }
    Ok(sha256(&tag[..]))
}
pub struct Replenish {
    pub count: usize,
    pub gateway: RouterHash,
    pub tunnel: TunnelId,
}
fn random_id() -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        random_array().map_err(|_| Error::Entropy)?,
    ))
}
/// Only the opaque encrypted receipt is forwarded. Its random key never
/// leaves the sender and is dropped immediately after encryption.
fn receipt(
    bundle: &Bundle<'_>,
    wall: Timestamp,
    now: Monotonic,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut key = Zeroizing::new([0; 32]);
    let mut tag = Zeroizing::new([0; 32]);
    fill_random(&mut *key).map_err(|_| Error::Entropy)?;
    fill_random(&mut *tag).map_err(|_| Error::Entropy)?;
    let status = ghosts_i2p_protocol::i2np::delivery_status(MessageId::new(bundle.id), wall);
    let expires = bundle.expires;
    let message = Message::new(
        Kind::DeliveryStatus,
        MessageId::new(random_id()?),
        expires,
        &status,
    )
    .map_err(|_| Error::Invalid)?;
    let inner = Bundle {
        id: random_id()?,
        expires,
        cloves: vec![LegacyClove {
            clove: Clove {
                delivery: Delivery::Local,
                message,
            },
            id: random_id()?,
            expires,
        }],
    };
    Sender::new(key, tag, now)?
        .seal(&inner, None, MAX_PAYLOAD, wall, now)
        .map(Zeroizing::new)
}
struct Offer {
    digest: Digest,
    expires: Timestamp,
    until: Monotonic,
    usable_until: Monotonic,
    tags: Zeroizing<Vec<Digest>>,
}
/// A single sending direction. Key and initial tag must be fresh for this session.
pub struct Sender {
    key: Key,
    ready: Vec<(Key, Monotonic)>,
    offered: BTreeMap<u32, Offer>,
    used_ids: BTreeSet<u32>,
    history: BTreeSet<Digest>,
    last: Monotonic,
}
impl Sender {
    pub fn new(key: Key, tag: Key, now: Monotonic) -> Result<Self, Error> {
        let digest = check(&key, &tag)?;
        Ok(Self {
            key,
            ready: vec![(tag, end(now, OUT)?)],
            offered: BTreeMap::new(),
            used_ids: BTreeSet::new(),
            history: BTreeSet::from([digest]),
            last: now,
        })
    }
    pub fn expire(&mut self, now: Monotonic) -> Result<(), Error> {
        advance(&mut self.last, now)?;
        self.ready.retain(|(_, expiry)| *expiry > now);
        self.offered.retain(|_, offer| offer.until > now);
        Ok(())
    }
    /// Match the exact encrypted status payload, not its replaceable wrapper
    /// or a caller-provided message ID. This proves return, not delivery.
    pub fn confirm(
        &mut self,
        returned: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<u32, Error> {
        self.expire(now)?;
        if returned.kind() != Kind::Garlic || returned.check_time(wall).is_err() {
            return Err(Error::Invalid);
        }
        let digest = sha256(returned.payload());
        let id = self
            .offered
            .iter()
            .find_map(|(&id, offer)| (offer.digest == digest && wall < offer.expires).then_some(id))
            .ok_or(Error::Unavailable)?;
        let offer = self.offered.remove(&id).ok_or(Error::Unavailable)?;
        for tag in offer.tags.iter() {
            self.ready.push((Zeroizing::new(*tag), offer.usable_until));
        }
        Ok(id)
    }
    /// Prepare a first Garlic payload using an external, recipient-bound
    /// encryption provider. No secret exponent operation is supplied here.
    /// The provider must validate the recipient and encrypt the packed block.
    /// The returned sender has no usable tags until a receipt is confirmed.
    pub fn bootstrap(
        bundle: &Bundle<'_>,
        request: Option<Replenish>,
        budget: usize,
        wall: Timestamp,
        now: Monotonic,
        encrypt: impl FnOnce(&[u8; RECOVERED_LEN]) -> Option<[u8; CIPHERTEXT_LEN]>,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::bootstrap_inner(bundle, request, budget, wall, now, |data| {
            let packed = legacy_encryption::pack(data);
            let header = encrypt(&packed).ok_or(Error::Unavailable)?;
            Ciphertext::parse(&header).map_err(|_| Error::Invalid)?;
            Ok(header)
        })
    }

    /// Bootstrap using the built-in ElGamal block encryption with the supplied
    /// 256-byte recipient public key.
    pub fn bootstrap_elgamal(
        bundle: &Bundle<'_>,
        request: Option<Replenish>,
        budget: usize,
        wall: Timestamp,
        now: Monotonic,
        public_key: &[u8; 256],
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::bootstrap_inner(bundle, request, budget, wall, now, |data| {
            let data = Zeroizing::new(*data);
            let header =
                legacy_encryption::encrypt(public_key, &data).map_err(|_| Error::Invalid)?;
            Ok(*header)
        })
    }

    /// Bootstrap using ElGamal with a caller-supplied fixed-base precomputation
    /// table (from `precomputation.elgamal=true` policy).
    pub fn bootstrap_elgamal_precomputed(
        bundle: &Bundle<'_>,
        request: Option<Replenish>,
        budget: usize,
        wall: Timestamp,
        now: Monotonic,
        public_key: &[u8; 256],
        precomputation: &legacy_encryption::Precomputation,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::bootstrap_inner(bundle, request, budget, wall, now, |data| {
            let data = Zeroizing::new(*data);
            let header = legacy_encryption::encrypt_precomputed(public_key, &data, precomputation)
                .map_err(|_| Error::Invalid)?;
            Ok(*header)
        })
    }

    /// Bootstrap using the built-in legacy ECIES-P256 block with the supplied
    /// 64-byte raw `x || y` public key (or 256-byte padded legacy key file).
    pub fn bootstrap_ecies_p256(
        bundle: &Bundle<'_>,
        request: Option<Replenish>,
        budget: usize,
        wall: Timestamp,
        now: Monotonic,
        public_key: &[u8],
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::bootstrap_inner(bundle, request, budget, wall, now, |data| {
            let data = Zeroizing::new(*data);
            let header = ecies_p256::encrypt(public_key, &data).map_err(|_| Error::Invalid)?;
            Ok(*header)
        })
    }

    fn bootstrap_inner(
        bundle: &Bundle<'_>,
        request: Option<Replenish>,
        budget: usize,
        wall: Timestamp,
        now: Monotonic,
        encrypt: impl FnOnce(&[u8; 222]) -> Result<[u8; CIPHERTEXT_LEN], Error>,
    ) -> Result<(Self, Vec<u8>), Error> {
        let room = budget
            .min(MAX_PAYLOAD)
            .checked_sub(4 + CIPHERTEXT_LEN)
            .ok_or(Error::Length)?;
        let mut data = Zeroizing::new([0; 222]);
        fill_random(&mut *data).map_err(|_| Error::Entropy)?;
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&data[..32]);
        if *key == [0; 32] {
            return Err(Error::Invalid);
        }
        let digest = Zeroizing::new(sha256(&data[32..64]));
        let mut sender = Self {
            key,
            ready: Vec::new(),
            offered: BTreeMap::new(),
            used_ids: BTreeSet::new(),
            history: BTreeSet::new(),
            last: now,
        };
        let body = sender.seal_body(bundle, request, room, wall, now, &digest)?;
        let header = encrypt(&data)?;
        let wire = frame(&header, &body);
        Ok((sender, wire))
    }
    /// A produced ciphertext irrevocably spends its tag. New random tags remain
    /// unusable until confirmation. The budget includes the Garlic length prefix.
    pub fn seal(
        &mut self,
        bundle: &Bundle<'_>,
        request: Option<Replenish>,
        budget: usize,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Vec<u8>, Error> {
        self.expire(now)?;
        let (tag, _) = self.ready.last().ok_or(Error::Unavailable)?;
        let digest = sha256(&tag[..]);
        let room = budget
            .min(MAX_PAYLOAD)
            .checked_sub(36)
            .ok_or(Error::Length)?;
        let body = self.seal_body(bundle, request, room, wall, now, &digest)?;
        let (tag, _) = self.ready.pop().ok_or(Error::Unavailable)?;
        Ok(frame(&tag[..], &body))
    }
    fn seal_body(
        &mut self,
        bundle: &Bundle<'_>,
        request: Option<Replenish>,
        room: usize,
        wall: Timestamp,
        now: Monotonic,
        digest: &Digest,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let replenish = request.as_ref().map_or(0, |r| r.count);
        if request.is_some() && replenish == 0 {
            return Err(Error::Invalid);
        }
        if replenish > MAX_TAGS
            || self.history.len() + replenish > MAX_HISTORY
            || self.ready.len().saturating_sub(1)
                + self.offered.values().map(|o| o.tags.len()).sum::<usize>()
                + replenish
                > MAX_TAGS
        {
            return Err(Error::Capacity);
        }
        if replenish > 0 && (bundle.id == 0 || self.used_ids.contains(&bundle.id)) {
            return Err(Error::Invalid);
        }
        let encrypted;
        let mut receipt_digest = None;
        let extra = if let Some(route) = request {
            encrypted = receipt(bundle, wall, now)?;
            receipt_digest = Some(sha256(&encrypted));
            let message = Message::new(
                Kind::Garlic,
                MessageId::new(random_id()?),
                bundle.expires,
                &encrypted,
            )
            .map_err(|_| Error::Invalid)?;
            let delivery = Delivery::Tunnel {
                gateway: route.gateway,
                id: route.tunnel,
            };
            Some(LegacyClove {
                clove: Clove { delivery, message },
                id: random_id()?,
                expires: bundle.expires,
            })
        } else {
            None
        };
        let payload =
            encode_with_receipt(bundle, extra.as_ref(), wall).map_err(|_| Error::Invalid)?;
        let size = (39 + 32 * replenish + payload.len()).next_multiple_of(16);
        if size > room {
            return Err(Error::Length);
        }
        let mut plain = Zeroizing::new(Vec::with_capacity(size));
        plain.extend_from_slice(&(replenish as u16).to_be_bytes());
        let mut tags = Zeroizing::new(vec![[0; 32]; replenish]);
        let mut fresh = BTreeSet::new();
        for next in tags.iter_mut() {
            fill_random(next).map_err(|_| Error::Entropy)?;
            let hash = sha256(next);
            if *next == [0; 32] || self.history.contains(&hash) || !fresh.insert(hash) {
                return Err(Error::Invalid);
            }
            plain.extend_from_slice(next);
        }
        plain.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        plain.extend_from_slice(&sha256(&payload));
        plain.push(0);
        plain.extend_from_slice(&payload);
        plain.resize(size, 0);
        aes256_cbc_encrypt(&self.key, iv(digest), &mut plain).map_err(|_| Error::Length)?;
        if let Some(digest) = receipt_digest {
            let offer = Offer {
                digest,
                expires: bundle.expires,
                until: end(now, CONFIRM)?,
                usable_until: end(now, OUT)?,
                tags,
            };
            self.offered.insert(bundle.id, offer);
            self.used_ids.insert(bundle.id);
            self.history.extend(fresh);
        }
        Ok(plain)
    }
}
fn frame(prefix: &[u8], encrypted: &[u8]) -> Vec<u8> {
    let len = prefix.len() + encrypted.len();
    let mut wire = Vec::with_capacity(len + 4);
    wire.extend_from_slice(&(len as u32).to_be_bytes());
    wire.extend_from_slice(prefix);
    wire.extend_from_slice(encrypted);
    wire
}
/// A separate incoming direction. Only tag digests need to be retained.
pub struct Receiver {
    key: Key,
    active: BTreeMap<Digest, Monotonic>,
    history: BTreeSet<Digest>,
    replay: LegacyReceiver,
    last: Monotonic,
}
impl Receiver {
    pub fn new(key: Key, tag: Key, now: Monotonic) -> Result<Self, Error> {
        let digest = check(&key, &tag)?;
        Ok(Self {
            key,
            active: BTreeMap::from([(digest, end(now, IN)?)]),
            history: BTreeSet::from([digest]),
            replay: LegacyReceiver::new(4096).map_err(|_| Error::Capacity)?,
            last: now,
        })
    }
    pub fn expire(&mut self, now: Monotonic) -> Result<(), Error> {
        advance(&mut self.last, now)?;
        self.active.retain(|_, expiry| *expiry > now);
        Ok(())
    }
    pub fn open<T>(
        &mut self,
        outer: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
        consume: impl FnOnce(Bundle<'_>) -> T,
    ) -> Result<T, Error> {
        self.expire(now)?;
        if outer.kind() != Kind::Garlic {
            return Err(Error::Invalid);
        }
        let Payload::Garlic(bytes) = outer.decode(wall).map_err(|_| Error::Invalid)? else {
            return Err(Error::Invalid);
        };
        let (tag, encrypted) = bytes.split_first_chunk::<32>().ok_or(Error::Length)?;
        if encrypted.len() < 48 || !encrypted.len().is_multiple_of(16) {
            return Err(Error::Length);
        }
        let digest = sha256(tag);
        self.active.remove(&digest).ok_or(Error::Unavailable)?;
        self.decrypt(encrypted, &digest, wall, now, consume)
    }
    fn decrypt<T>(
        &mut self,
        encrypted: &[u8],
        digest: &Digest,
        wall: Timestamp,
        now: Monotonic,
        consume: impl FnOnce(Bundle<'_>) -> T,
    ) -> Result<T, Error> {
        let mut plain = Zeroizing::new(encrypted.to_vec());
        aes256_cbc_decrypt(&self.key, iv(digest), &mut plain).map_err(|_| Error::Invalid)?;
        let mut c = ByteCursor::new(&plain);
        let n = usize::from(c.read_u16_be().map_err(|_| Error::Invalid)?);
        if n + self.active.len() > MAX_TAGS || n + self.history.len() > MAX_HISTORY {
            return Err(Error::Invalid);
        }
        let mut fresh = BTreeSet::new();
        for _ in 0..n {
            let next = c.read_bytes(32).map_err(|_| Error::Invalid)?;
            let hash = sha256(next);
            if next == [0; 32] || self.history.contains(&hash) || !fresh.insert(hash) {
                return Err(Error::Invalid);
            }
        }
        let size = c.read_u32_be().map_err(|_| Error::Invalid)? as usize;
        let expected = c.read_bytes(32).map_err(|_| Error::Invalid)?;
        if c.read_u8().map_err(|_| Error::Invalid)? != 0 {
            return Err(Error::Invalid);
        }
        let payload = c.read_bytes(size).map_err(|_| Error::Invalid)?;
        if c.remaining() >= 16 || sha256(payload) != expected {
            return Err(Error::Invalid);
        }
        let expiry = end(now, IN)?;
        let bundle = self
            .replay
            .receive(payload, wall)
            .map_err(|_| Error::Invalid)?;
        self.active.extend(fresh.iter().map(|hash| (*hash, expiry)));
        self.history.extend(fresh);
        Ok(consume(bundle))
    }
}

/// Explicitly selected new-session mode, never a fallback for unknown tags.
/// One replay window per recipient. Drive time with the trusted local wall clock.
pub struct Bootstrap {
    seen: BTreeMap<Digest, (Digest, Timestamp)>,
    last: Timestamp,
    clock: Monotonic,
}
impl Default for Bootstrap {
    fn default() -> Self {
        Self {
            seen: BTreeMap::new(),
            last: Timestamp::from_millis(0),
            clock: Monotonic::from_micros(0),
        }
    }
}
impl Bootstrap {
    /// The injected recovery step must perform group validation and private-key
    /// decryption. No such provider is enabled by default. A successful parse
    /// alone does not authorize delivery or establish the sender's identity.
    pub fn open<T>(
        &mut self,
        outer: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
        recover: impl FnOnce(Ciphertext<'_>) -> Option<Zeroizing<[u8; RECOVERED_LEN]>>,
        consume: impl FnOnce(Bundle<'_>) -> T,
    ) -> Result<(Receiver, T), Error> {
        self.open_with(
            outer,
            wall,
            now,
            |header| {
                let ciphertext = Ciphertext::parse(header).map_err(|_| Error::Invalid)?;
                let recovered = recover(ciphertext).ok_or(Error::Invalid)?;
                legacy_encryption::unpack(&recovered).map_err(|_| Error::Invalid)
            },
            consume,
        )
    }

    /// Open an ElGamal-bootstrapped legacy session using the supplied 256-byte
    /// private key and built-in group-14 decryption.
    pub fn open_elgamal<T>(
        &mut self,
        outer: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
        private_key: &[u8; 256],
        consume: impl FnOnce(Bundle<'_>) -> T,
    ) -> Result<(Receiver, T), Error> {
        self.open_with(
            outer,
            wall,
            now,
            |header| {
                let ciphertext = Ciphertext::parse(header).map_err(|_| Error::Invalid)?;
                let _ = ciphertext;
                legacy_encryption::decrypt(private_key, header).map_err(|_| Error::Invalid)
            },
            consume,
        )
    }

    /// Open a legacy ECIES-P256-bootstrapped session using the supplied raw
    /// 32-byte private scalar (or 256-byte padded legacy key-file prefix).
    pub fn open_ecies_p256<T>(
        &mut self,
        outer: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
        private_key: &[u8],
        consume: impl FnOnce(Bundle<'_>) -> T,
    ) -> Result<(Receiver, T), Error> {
        self.open_with(
            outer,
            wall,
            now,
            |header| ecies_p256::decrypt(private_key, header).map_err(|_| Error::Invalid),
            consume,
        )
    }

    fn open_with<T>(
        &mut self,
        outer: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
        decrypt: impl FnOnce(&[u8; CIPHERTEXT_LEN]) -> Result<Zeroizing<[u8; 222]>, Error>,
        consume: impl FnOnce(Bundle<'_>) -> T,
    ) -> Result<(Receiver, T), Error> {
        advance(&mut self.clock, now)?;
        if wall < self.last {
            return Err(Error::Time);
        }
        self.last = wall;
        self.seen.retain(|_, (_, until)| *until > wall);
        if outer.kind() != Kind::Garlic {
            return Err(Error::Invalid);
        }
        let Payload::Garlic(bytes) = outer.decode(wall).map_err(|_| Error::Invalid)? else {
            return Err(Error::Invalid);
        };
        let (header, encrypted) = bytes
            .split_first_chunk::<CIPHERTEXT_LEN>()
            .ok_or(Error::Length)?;
        // 39-byte AES header plus a minimum 48-byte legacy bundle.
        if encrypted.len() < 96 || !encrypted.len().is_multiple_of(16) {
            return Err(Error::Length);
        }
        let digest = sha256(header);
        if self.seen.contains_key(&digest) {
            return Err(Error::Unavailable);
        }
        if self.seen.len() >= 256 {
            return Err(Error::Capacity);
        }
        let data = decrypt(header)?;
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&data[..32]);
        if *key == [0; 32] {
            return Err(Error::Invalid);
        }
        // Legacy ciphertexts can be rerandomized without changing plaintext.
        let fingerprint = sha256(&data[..64]);
        if self.seen.values().any(|(prior, _)| *prior == fingerprint) {
            return Err(Error::Unavailable);
        }
        let iv_hash = Zeroizing::new(sha256(&data[32..64]));
        let mut receiver = Receiver {
            key,
            active: BTreeMap::new(),
            history: BTreeSet::new(),
            replay: LegacyReceiver::new(4096).map_err(|_| Error::Capacity)?,
            last: now,
        };
        let result = receiver.decrypt(encrypted, &iv_hash, wall, now, |bundle| {
            self.seen.insert(digest, (fingerprint, bundle.expires));
            consume(bundle)
        })?;
        Ok((receiver, result))
    }
}
