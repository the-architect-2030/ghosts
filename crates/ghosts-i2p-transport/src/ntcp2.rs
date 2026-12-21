//! Standard NTCP2. Typed handshake transitions and independent
//! directional data keys. No socket adapter or automatic peer connections.
mod handshake;
use ghosts_i2p_core::{
    time::Timestamp,
    wire::{ByteCursor, RouterHash},
};
use ghosts_i2p_crypto::{
    noise::SymmetricState,
    symmetric::{
        chacha::{aead_decrypt, aead_encrypt},
        kdf::hkdf_sha256,
        nonce::NonceCounter,
        siphash::siphash24_bytes,
    },
};
use ghosts_i2p_protocol::{
    i2np::{Format, Message, TimeStatus, time_status},
    router_info::RouterInfo,
};
pub use handshake::{
    Initiator, ReplayCache, Responder, Time, VERSION, mlkem_variant_for_version,
    responder_request_len, responder_request_len_with_reserved_policy,
    responder_request_len_with_reserved_policy_and_version,
};
use zeroize::Zeroizing;

pub const MAX_PLAINTEXT: usize = 65519;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Closed,
    Length,
    Authentication,
    Nonce,
    Block,
    Order,
    Time,
    Identity,
    Network,
    Unsupported,
    Entropy,
    Agreement,
    Replay,
    Capacity,
    Policy,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "NTCP2: {self:?}")
    }
}
impl std::error::Error for Error {}

struct Direction {
    key: Zeroizing<[u8; 32]>,
    sip: Zeroizing<[u8; 16]>,
    iv: Zeroizing<[u8; 8]>,
    nonces: NonceCounter,
}
impl Direction {
    fn new(key: [u8; 32], material: &[u8]) -> Self {
        Self {
            key: Zeroizing::new(key),
            sip: Zeroizing::new(material[..16].try_into().expect("SipHash key")),
            iv: Zeroizing::new(material[16..24].try_into().expect("SipHash IV")),
            nonces: NonceCounter::new(),
        }
    }
    fn mask(&mut self) -> u16 {
        *self.iv = siphash24_bytes(&self.sip, &self.iv[..]);
        u16::from_le_bytes([self.iv[0], self.iv[1]])
    }
}

/// Not cloneable: each direction has one owner for its entire nonce stream.
pub struct Session {
    peer: RouterHash,
    peer_record: Vec<u8>,
    send: Direction,
    recv: Direction,
    buffered: Vec<u8>,
    expected: Option<usize>,
    closed: bool,
}
impl Session {
    fn derive(
        state: SymmetricState,
        peer: RouterHash,
        initiator: bool,
        peer_record: Vec<u8>,
    ) -> Self {
        let (a, b) = state.split();
        let ck = Zeroizing::new(state.chaining_key());
        let mut ask = Zeroizing::new([0; 32]);
        hkdf_sha256(&ck[..], &[], b"ask", &mut ask[..]).expect("fixed HKDF output");
        let mut label = [0; 39];
        label[..32].copy_from_slice(&state.handshake_hash());
        label[32..].copy_from_slice(b"siphash");
        let mut master = Zeroizing::new([0; 32]);
        hkdf_sha256(&ask[..], &label, &[], &mut master[..]).expect("fixed HKDF output");
        let mut both = Zeroizing::new([0; 64]);
        hkdf_sha256(&master[..], &[], &[], &mut both[..]).expect("fixed HKDF output");
        let ab = Direction::new(a, &both[..32]);
        let ba = Direction::new(b, &both[32..]);
        let (send, recv) = if initiator { (ab, ba) } else { (ba, ab) };
        Self {
            peer,
            peer_record,
            send,
            recv,
            buffered: Vec::new(),
            expected: None,
            closed: false,
        }
    }
    pub fn peer(&self) -> RouterHash {
        self.peer
    }
    /// Authenticated peer RouterInfo bytes carried by the XK handshake.
    pub fn peer_record(&self) -> &[u8] {
        &self.peer_record
    }
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Bind the queued destination and transport to this handshake before
    /// consuming the frame. The manager's memory permit follows the input.
    pub fn seal_queued(
        &mut self,
        frame: crate::manager::Frame,
        now: Timestamp,
    ) -> Result<Vec<u8>, Error> {
        if frame.peer() != self.peer || frame.mode() != crate::manager::Mode::Ntcp2 {
            return Err(Error::Identity);
        }
        if time_status(frame.expires(), now) != TimeStatus::Valid {
            return Err(Error::Time);
        }
        let mut payload = Zeroizing::new(Vec::with_capacity(frame.bytes().len() + 3));
        payload.push(3);
        payload.extend_from_slice(&(frame.bytes().len() as u16).to_be_bytes());
        payload.extend_from_slice(frame.bytes());
        self.seal(&payload, now)
    }

    /// Local syntax errors consume no counter. After success the complete
    /// encrypted frame must be sent in sequence or the session discarded.
    pub fn seal(&mut self, plaintext: &[u8], now: Timestamp) -> Result<Vec<u8>, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let terminal = validate_blocks(plaintext, now)?;
        self.closed = true;
        let nonce = self.send.nonces.next_nonce().ok_or(Error::Nonce)?;
        let encrypted = aead_encrypt(&self.send.key, &nonce, &[], plaintext)
            .map_err(|_| Error::Authentication)?;
        let length = (encrypted.len() as u16) ^ self.send.mask();
        let mut out = Vec::with_capacity(2 + encrypted.len());
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(&encrypted);
        self.closed = terminal;
        Ok(out)
    }

    /// Consume up to one frame. Call again with the unused suffix for coalesced
    /// input. Never return partial plaintext or resynchronize after an error.
    pub fn receive(&mut self, input: &[u8], now: Timestamp) -> Result<Received, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        let mut used = 0;
        if self.expected.is_none() {
            let n = input.len().min(2 - self.buffered.len());
            self.buffered.extend_from_slice(&input[..n]);
            used += n;
            if self.buffered.len() < 2 {
                return Ok(Received {
                    used,
                    plaintext: None,
                });
            }
            let length =
                u16::from_be_bytes([self.buffered[0], self.buffered[1]]) ^ self.recv.mask();
            self.buffered.clear();
            if length < 16 {
                self.closed = true;
                return Err(Error::Length);
            }
            self.expected = Some(usize::from(length));
        }
        let len = self.expected.expect("decoded frame size");
        let n = (input.len() - used).min(len - self.buffered.len());
        self.buffered.extend_from_slice(&input[used..used + n]);
        used += n;
        if self.buffered.len() < len {
            return Ok(Received {
                used,
                plaintext: None,
            });
        }
        self.closed = true;
        let nonce = self.recv.nonces.next_nonce().ok_or(Error::Nonce)?;
        let plaintext = Zeroizing::new(
            aead_decrypt(&self.recv.key, &nonce, &[], &self.buffered)
                .map_err(|_| Error::Authentication)?,
        );
        self.buffered.clear();
        self.expected = None;
        self.closed = validate_blocks(&plaintext, now)?;
        Ok(Received {
            used,
            plaintext: Some(plaintext),
        })
    }

    pub fn finish(&mut self) -> Result<(), Error> {
        self.closed = true;
        if self.expected.is_some() || !self.buffered.is_empty() {
            return Err(Error::Length);
        }
        Ok(())
    }
}

pub struct Received {
    pub used: usize,
    pub plaintext: Option<Zeroizing<Vec<u8>>>,
}

/// Validate the entire frame before exposing any block to a consumer. Unknown
/// types are length-delimited and skipped. Payload trust checks stay downstream.
fn validate_blocks(bytes: &[u8], now: Timestamp) -> Result<bool, Error> {
    if bytes.len() > MAX_PLAINTEXT {
        return Err(Error::Length);
    }
    let mut c = ByteCursor::new(bytes);
    let mut termination = false;
    while !c.is_empty() {
        let kind = c.read_u8().map_err(|_| Error::Length)?;
        let len = c.read_u16_be().map_err(|_| Error::Length)?;
        let body = c.read_bytes(len.into()).map_err(|_| Error::Length)?;
        if termination && kind != 254 {
            return Err(Error::Order);
        }
        match kind {
            0 => {
                let secs = u32::from_be_bytes(body.try_into().map_err(|_| Error::Block)?);
                if u64::from(secs).abs_diff(now.seconds()) > 60 {
                    return Err(Error::Time);
                }
            }
            2 => {
                let (&flags, record) = body.split_first().ok_or(Error::Block)?;
                if flags & !1 != 0 {
                    return Err(Error::Block);
                }
                RouterInfo::parse(record).map_err(|_| Error::Block)?;
            }
            3 => {
                let msg = Message::parse(Format::Transport, body).map_err(|_| Error::Block)?;
                if time_status(msg.expires(), now) != TimeStatus::Valid {
                    return Err(Error::Time);
                }
            }
            4 => {
                if body.len() < 9 {
                    return Err(Error::Block);
                }
                termination = true;
            }
            254 if !c.is_empty() => return Err(Error::Order),
            _ => (),
        }
    }
    Ok(termination)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reference_siphash_mask_and_direction_exhaustion() {
        // SipHash-2-4 published vector, key 00..0f, message 00..07.
        let mut material = [0; 32];
        for (i, b) in material.iter_mut().enumerate() {
            *b = (i % 16) as u8;
        }
        let mut dir = Direction::new([0; 32], &material);
        assert_eq!(dir.mask(), 0x2462);
        assert_eq!(*dir.iv, 0x93f5f5799a932462u64.to_le_bytes());
        let mut session = Session::derive(
            ghosts_i2p_crypto::noise::init_noise_xk_ntcp2(&[1; 32]),
            RouterHash::from_bytes([2; 32]),
            true,
            Vec::new(),
        );
        session.send.nonces = NonceCounter::starting_at(u64::MAX);
        assert_eq!(
            session.seal(&[], Timestamp::from_millis(0)).err(),
            Some(Error::Nonce)
        );
        assert!(session.is_closed());
    }
}
