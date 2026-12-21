//! SSU2 data-packet protection only. Requires a fresh, authenticated data
//! chaining key from a separate handshake; no session establishment or I/O.
use ghosts_i2p_crypto::symmetric::{
    chacha::{aead_decrypt, aead_encrypt, chacha20_xor_with_counter},
    kdf::hkdf_sha256,
    nonce::noise_nonce,
};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

pub const MAX_DATAGRAM: usize = 1500;
pub const MAX_BODY: usize = MAX_DATAGRAM - 32;
pub const WINDOW: u32 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length,
    Authentication,
    Header,
    Exhausted,
    Closed,
    Timeout,
    Replay,
    InvalidAck,
    Fragment,
    Conflict,
    Capacity,
    Clock,
    Expired,
    InvalidMessage,
    Unsupported,
    Block,
    Entropy,
    Agreement,
    Identity,
    Token,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SSU2: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Opaque eight-byte connection identifiers preserve the exact wire order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub connection: [u8; 8],
    pub number: u32,
    pub immediate_ack: bool,
}
impl Header {
    pub fn bytes(&self) -> [u8; 16] {
        let mut out = [0; 16];
        out[..8].copy_from_slice(&self.connection);
        out[8..12].copy_from_slice(&self.number.to_be_bytes());
        out[12] = 6;
        out[13] = u8::from(self.immediate_ack);
        out
    }
    fn parse(bytes: &[u8; 16]) -> Result<Self, Error> {
        if bytes[12] != 6 || bytes[13] > 1 || bytes[14..] != [0, 0] {
            return Err(Error::Header);
        }
        Ok(Self {
            connection: bytes[..8].try_into().expect("header prefix"),
            number: u32::from_be_bytes(bytes[8..12].try_into().expect("packet number")),
            immediate_ack: bytes[13] != 0,
        })
    }
}

struct Direction {
    intro: Zeroizing<[u8; 32]>,
    key: Zeroizing<[u8; 32]>,
    header: Zeroizing<[u8; 32]>,
    connection: [u8; 8],
}
impl Direction {
    fn derive(seed: &[u8], intro: [u8; 32], connection: [u8; 8]) -> Self {
        let mut bytes = Zeroizing::new([0; 64]);
        hkdf_sha256(seed, &[], b"HKDFSSU2DataKeys", &mut bytes[..]).expect("fixed HKDF");
        Self {
            intro: Zeroizing::new(intro),
            key: Zeroizing::new(bytes[..32].try_into().expect("data key")),
            header: Zeroizing::new(bytes[32..].try_into().expect("header key")),
            connection,
        }
    }
    fn mask(&self, header: &mut [u8; 16], ciphertext: &[u8]) {
        // Each nonce is one half of the 24-byte ciphertext/tag suffix.
        let tail = &ciphertext[ciphertext.len() - 24..];
        let (a, b) = tail.split_at(12);
        chacha20_xor_with_counter(
            &self.intro,
            1,
            a.try_into().expect("nonce"),
            &mut header[..8],
        );
        chacha20_xor_with_counter(
            &self.header,
            1,
            b.try_into().expect("nonce"),
            &mut header[8..],
        );
    }
}
pub struct Sender {
    keys: Direction,
    next: Option<u32>,
}
pub struct Receiver {
    keys: Direction,
    seen: BTreeSet<u32>,
}
pub struct Packet {
    pub header: Header,
    pub body: Zeroizing<Vec<u8>>,
}

/// Endpoint material from a separately authenticated handshake.
pub struct Endpoint {
    pub intro: [u8; 32],
    pub connection: [u8; 8],
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// Derive independent directional streams. No default chain or random fallback.
/// Never restart a sender from a previously used handshake key.
pub fn data_phase(
    chain: Zeroizing<[u8; 32]>,
    role: Role,
    local: Endpoint,
    remote: Endpoint,
    first: u32,
) -> (Sender, Receiver) {
    let mut seeds = Zeroizing::new([0; 64]);
    hkdf_sha256(&chain[..], &[], &[], &mut seeds[..]).expect("fixed HKDF");
    let (ab, ba) = seeds.split_at(32);
    let (tx, rx) = match role {
        Role::Initiator => (ab, ba),
        Role::Responder => (ba, ab),
    };
    (
        Sender {
            keys: Direction::derive(tx, remote.intro, remote.connection),
            next: Some(first),
        },
        Receiver {
            keys: Direction::derive(rx, local.intro, local.connection),
            seen: BTreeSet::new(),
        },
    )
}

impl Sender {
    pub(super) fn next_number(&self) -> Option<u32> {
        self.next
    }
    pub fn seal(&mut self, payload: &[u8], immediate_ack: bool) -> Result<Vec<u8>, Error> {
        if !(8..=MAX_BODY).contains(&payload.len()) {
            return Err(Error::Length);
        }
        let number = self.next.ok_or(Error::Exhausted)?;
        self.next = number.checked_add(1);
        let mut header = Header {
            connection: self.keys.connection,
            number,
            immediate_ack,
        }
        .bytes();
        let encrypted = aead_encrypt(
            &self.keys.key,
            &noise_nonce(number.into()),
            &header,
            payload,
        )
        .map_err(|_| Error::Authentication)?;
        self.keys.mask(&mut header, &encrypted);
        let mut out = Vec::with_capacity(16 + encrypted.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&encrypted);
        Ok(out)
    }
}
impl Receiver {
    pub fn open(&mut self, bytes: &[u8]) -> Result<Packet, Error> {
        if !(40..=MAX_DATAGRAM).contains(&bytes.len()) {
            return Err(Error::Length);
        }
        let mut raw = bytes[..16].try_into().expect("checked header");
        self.keys.mask(&mut raw, &bytes[16..]);
        let header = Header::parse(&raw)?;
        if header.connection != self.keys.connection {
            return Err(Error::Header);
        }
        let n = header.number;
        if self.seen.contains(&n)
            || self
                .seen
                .last()
                .is_some_and(|hi| hi.saturating_sub(n) >= WINDOW)
        {
            return Err(Error::Replay);
        }
        let body = Zeroizing::new(
            aead_decrypt(&self.keys.key, &noise_nonce(n.into()), &raw, &bytes[16..])
                .map_err(|_| Error::Authentication)?,
        );
        // No unauthenticated packet advances or allocates replay state.
        self.seen.insert(n);
        while self
            .seen
            .first()
            .is_some_and(|first| n.saturating_sub(*first) >= WINDOW)
        {
            self.seen.pop_first();
        }
        Ok(Packet { header, body })
    }
    pub fn acknowledged(&self) -> &BTreeSet<u32> {
        &self.seen
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn header_mask_uses_counter_one_and_disjoint_nonce_suffixes() {
        // RFC 8439 section 2.3.2 block function, first eight keystream bytes.
        let key = std::array::from_fn(|i| i as u8);
        let mut direction = Direction::derive(&key, key, [0; 8]);
        *direction.header = key;
        let mut suffix = [0; 24];
        suffix[..12].copy_from_slice(&[0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0]);
        let mut head = [0; 16];
        direction.mask(&mut head, &suffix);
        assert_eq!(head[..8], [0x10, 0xf1, 0xe7, 0xe4, 0xd1, 0x3b, 0x59, 0x15]);
        assert_ne!(head[..8], head[8..]);
        suffix.rotate_left(12);
        let mut reversed = [0; 16];
        direction.mask(&mut reversed, &suffix);
        assert_eq!(head[..8], reversed[8..]);
    }
}
