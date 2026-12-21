//! Offline ECIES-X25519-AEAD ratchet IK handshake flights.
//!
//! # Overview
//!
//! Existing destinations establish a ratchet session with a three-part IK
//! exchange: the initiator sends a New Session (`Initiation`), the responder
//! answers with a New Session Reply (`Reply`), and both sides derive the
//! `Existing` session state. Optional ML-KEM-512/768/1024 variants insert a
//! post-quantum encapsulation frame into the same flights.
//!
//! Elligator2 representatives are wire-only encodings; Noise transcripts mix
//! the decoded X25519 public keys. Parsing validates frame lengths, variant
//! consistency, expiries and replay state before accepting a flight:
//!
//! * [`initiate`]/[`initiate_cloves`] create the first flight and a [`Waiting`]
//!   object holding expected reply tags.
//! * [`Listener::accept`] verifies the first flight and returns [`Accepted`]
//!   plus the decrypted message payload.
//! * [`Accepted::respond`] builds the [`Reply`] and responder session.
//! * [`Waiting::finish`] validates the reply and returns the initiator session.
//!
//! No sockets or timers live here; callers supply wall/monotonic clock samples
//! and bound all payloads with the supplied budget.
use super::{
    Chain, DEFAULT_RECEIVE_WINDOW, Error, Existing, Key, MAX_PAYLOAD, Message, Monotonic, Role,
    SessionId, Timestamp, aead_decrypt, aead_encrypt, split,
};
use crate::{
    garlic::{Clove, Delivery},
    ratchet::oneway,
};
use ghosts_i2p_crypto::{
    blinding,
    ml_kem::{MlKemPrivateKey, MlKemPublicKey, MlKemVariant},
    modern::x25519::{X25519Private as Private, X25519Public as Public},
    noise::{SymmetricState, init_noise_ik_ratchet, init_noise_ik_ratchet_mlkem},
};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Parsed or constructed first ratchet flight (New Session / NS).
///
/// Holds the wire-only Elligator2 representative, ephemeral key, optional
/// ML-KEM frame and encrypted static/payload fields. It is not a finished
/// session; the sender keeps a [`Waiting`] and the responder processes the
/// initiation through [`Listener::accept`].
pub struct Initiation {
    representative: [u8; 32],
    ephemeral: Public,
    pq_cipher: Option<Vec<u8>>,
    encrypted_static: Vec<u8>,
    payload: Vec<u8>,
    pq_variant: Option<MlKemVariant>,
}
/// Parsed or constructed responder flight (New Session Reply / NSR).
///
/// Carries the selected 8-byte reply tag, responder Elligator2 representative,
/// optional ML-KEM ciphertext frame, proof and encrypted payload. The initiator
/// accepts it through [`Waiting::finish`].
pub struct Reply {
    representative: [u8; 32],
    tag: [u8; 8],
    ephemeral: Public,
    pq_cipher: Option<Vec<u8>>,
    proof: Vec<u8>,
    payload: Vec<u8>,
    pq_variant: Option<MlKemVariant>,
}
// Pinned ECIESX25519_NSR_NUM_GENERATED_TAGS. Accept one winner only.
pub(crate) const REPLY_WINDOW: usize = 12;
/// Initiator state after sending an [`Initiation`], awaiting a [`Reply`].
///
/// Holds the generated receive tags, Noise transcript, ephemeral key and
/// optional ML-KEM private key. A failed reply check consumes this state; do
/// not retry a modified transcript with the same object.
pub struct Waiting {
    tags: [[u8; 8]; REPLY_WINDOW],
    identity: Private,
    ephemeral: Private,
    state: SymmetricState,
    started: Monotonic,
    pq_private: Option<MlKemPrivateKey>,
    pq_variant: Option<MlKemVariant>,
}
/// Verified initiator first flight ready to produce one responder flight.
///
/// Produced by [`Listener::accept`] after replay, clock, length, key and
/// authentication checks. Consumed by [`Accepted::respond`] to build the
/// [`Reply`] and responder-side session.
pub struct Accepted {
    peer: Public,
    ephemeral: Public,
    state: SymmetricState,
    started: Monotonic,
    pq_remote: Option<MlKemPublicKey>,
    pq_variant: Option<MlKemVariant>,
}
/// Per-static-key replay window for incoming ratchet initiations.
///
/// Tracks seen ephemeral representative hashes with a bounded 256-entry cap
/// and enforces monotonic wall/monotonic clocks across calls.
pub struct Listener {
    identity: Private,
    seen: BTreeMap<[u8; 32], u64>,
    last: Timestamp,
    clock: Monotonic,
}
fn fresh() -> Result<(Private, [u8; 32]), Error> {
    blinding::generate().map_err(|e| match e {
        blinding::Error::Entropy => Error::Entropy,
        blinding::Error::Exhausted => Error::Exhausted,
        blinding::Error::Invalid
        | blinding::Error::UnsupportedSignature
        | blinding::Error::MalformedAddress
        | blinding::Error::Crypto => Error::InvalidKey,
    })
}
fn frame(fields: &[&[u8]], budget: usize) -> Result<Vec<u8>, Error> {
    let len: usize = fields.iter().map(|field| field.len()).sum();
    if len + 4 > budget.min(MAX_PAYLOAD) {
        return Err(Error::Length);
    }
    let mut wire = Vec::with_capacity(len + 4);
    wire.extend_from_slice(&(len as u32).to_be_bytes());
    for field in fields {
        wire.extend_from_slice(field);
    }
    Ok(wire)
}
fn body<'a>(message: &Message<'a>, wall: Timestamp) -> Result<&'a [u8], Error> {
    use ghosts_i2p_protocol::i2np::{Kind, Payload};
    if message.kind() != Kind::Garlic {
        return Err(Error::Length);
    }
    let Payload::Garlic(raw) = message.decode(wall).map_err(|_| Error::Length)? else {
        return Err(Error::Length);
    };
    Ok(raw)
}
impl Initiation {
    /// Length-prefixed I2NP Garlic payload, without its outer header.
    pub fn encode(&self, budget: usize) -> Result<Vec<u8>, Error> {
        if let Some(pq_cipher) = &self.pq_cipher {
            frame(
                &[
                    &self.representative,
                    pq_cipher,
                    &self.encrypted_static,
                    &self.payload,
                ],
                budget,
            )
        } else {
            frame(
                &[&self.representative, &self.encrypted_static, &self.payload],
                budget,
            )
        }
    }
    /// Parse a standard (no ML-KEM frame) `Initiation` from an I2NP Garlic
    /// message, validating lengths and decoding the Elligator2 representative.
    pub fn parse(message: &Message<'_>, wall: Timestamp) -> Result<Self, Error> {
        Self::parse_with_variant(message, wall, None)
    }
    /// Parse an `Initiation` for an optional ML-KEM hybrid variant.
    ///
    /// The variant determines the expected encapsulation-key frame size; a
    /// mismatch, short payload or invalid representative fails closed.
    pub fn parse_with_variant(
        message: &Message<'_>,
        wall: Timestamp,
        variant: Option<MlKemVariant>,
    ) -> Result<Self, Error> {
        let raw = body(message, wall)?;
        let frame_len = variant.map_or(0, |v| v.public_key_len() + 16);
        if raw.len() < 96 + frame_len {
            return Err(Error::Length);
        }
        let representative = raw[..32].try_into().map_err(|_| Error::Length)?;
        let ephemeral = blinding::decode(representative).map_err(|_| Error::InvalidKey)?;
        let pq_cipher = if frame_len > 0 {
            Some(raw[32..32 + frame_len].to_vec())
        } else {
            None
        };
        let static_start = 32 + frame_len;
        Ok(Self {
            representative,
            ephemeral,
            pq_cipher,
            encrypted_static: raw[static_start..static_start + 48].to_vec(),
            payload: raw[static_start + 48..].to_vec(),
            pq_variant: variant,
        })
    }
}
impl Reply {
    /// Return the 8-byte reply tag selected by the responder.
    pub fn tag(&self) -> [u8; 8] {
        self.tag
    }
    /// Encode the reply payload with its 4-byte length prefix, rejecting
    /// messages that exceed `budget` or the protocol payload bound.
    pub fn encode(&self, budget: usize) -> Result<Vec<u8>, Error> {
        if let Some(pq_cipher) = &self.pq_cipher {
            frame(
                &[
                    &self.tag,
                    &self.representative,
                    pq_cipher,
                    &self.proof,
                    &self.payload,
                ],
                budget,
            )
        } else {
            frame(
                &[&self.tag, &self.representative, &self.proof, &self.payload],
                budget,
            )
        }
    }
    /// Parse a standard (no ML-KEM frame) `Reply` from an I2NP Garlic message,
    /// checking the tag/representative/proof field bounds.
    pub fn parse(message: &Message<'_>, wall: Timestamp) -> Result<Self, Error> {
        Self::parse_with_variant(message, wall, None)
    }
    /// Parse a `Reply` for an optional ML-KEM hybrid variant.
    ///
    /// The variant fixes the expected ML-KEM ciphertext frame size; wrong
    /// lengths, invalid representatives or truncated fields fail closed.
    pub fn parse_with_variant(
        message: &Message<'_>,
        wall: Timestamp,
        variant: Option<MlKemVariant>,
    ) -> Result<Self, Error> {
        let raw = body(message, wall)?;
        let frame_len = variant.map_or(0, |v| v.ciphertext_len() + 16);
        if raw.len() < 72 + frame_len {
            return Err(Error::Length);
        }
        let tag = raw[..8].try_into().map_err(|_| Error::Length)?;
        let representative = raw[8..40].try_into().map_err(|_| Error::Length)?;
        let ephemeral = blinding::decode(representative).map_err(|_| Error::InvalidKey)?;
        let pq_cipher = if frame_len > 0 {
            Some(raw[40..40 + frame_len].to_vec())
        } else {
            None
        };
        let proof_start = 40 + frame_len;
        Ok(Self {
            representative,
            tag,
            ephemeral,
            pq_cipher,
            proof: raw[proof_start..proof_start + 16].to_vec(),
            payload: raw[proof_start + 16..].to_vec(),
            pq_variant: variant,
        })
    }
}
fn mix(state: &mut SymmetricState, local: &Private, remote: &Public) -> Result<(), Error> {
    let secret = local.diffie_hellman(remote).ok_or(Error::InvalidKey)?;
    state.mix_key(secret.as_bytes());
    Ok(())
}
fn start_with_variant(
    responder: &Public,
    ephemeral: &Public,
    variant: Option<MlKemVariant>,
) -> SymmetricState {
    let mut state = match variant {
        Some(variant) => init_noise_ik_ratchet_mlkem(variant, responder.as_bytes()),
        None => init_noise_ik_ratchet(responder.as_bytes()),
    };
    state.mix_hash(ephemeral.as_bytes());
    state
}
fn reply_chain(state: &SymmetricState) -> Chain {
    let root = Zeroizing::new(state.chaining_key());
    let (seed, _) = split(&root[..], &[], b"SessionReplyTags");
    Chain::new(&root, seed)
}
fn reply_tags(state: &SymmetricState) -> Result<[[u8; 8]; REPLY_WINDOW], Error> {
    let mut chain = reply_chain(state);
    let mut tags = [[0; 8]; REPLY_WINDOW];
    for i in 0..REPLY_WINDOW {
        let (tag, _) = chain.take()?;
        if tags[..i].contains(&tag) {
            return Err(Error::Collision);
        }
        tags[i] = tag;
    }
    Ok(tags)
}
fn attachment(state: &SymmetricState) -> Key {
    let root = Zeroizing::new(state.chaining_key());
    let (_, ba) = split(&root[..], &[], &[]);
    split(&ba[..], &[], b"AttachPayloadKDF").0
}
pub(crate) fn timely(start: Monotonic, now: Monotonic) -> Result<(), Error> {
    if now < start || now.micros() - start.micros() >= 60_000_000 {
        return Err(Error::Time);
    }
    Ok(())
}
fn payload(
    msg: Message<'_>,
    wall: Timestamp,
    overhead: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let clove = Clove {
        delivery: Delivery::Local,
        message: msg,
    };
    payload_cloves(&[clove], wall, overhead)
}
fn payload_cloves(
    cloves: &[Clove<'_>],
    wall: Timestamp,
    overhead: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    // DateTime profile; its router wrapper reserves 52 bytes; adjust for the
    // larger NS or NSR envelope.
    oneway::encode_cloves(cloves, wall, true, MAX_PAYLOAD - overhead + 52)
        .map_err(|_| Error::Length)
}
/// Pin the responder static key before creating the first flight.
pub fn initiate(
    identity: &Private,
    responder: &Public,
    message: Message<'_>,
    wall: Timestamp,
    now: Monotonic,
) -> Result<(Initiation, Waiting), Error> {
    initiate_with_variant(identity, responder, None, message, wall, now)
}
/// Initiate an IK handshake with an explicit ML-KEM hybrid variant (or `None`
/// for the standard ECIES-X25519 protocol).
pub fn initiate_with_variant(
    identity: &Private,
    responder: &Public,
    variant: Option<MlKemVariant>,
    message: Message<'_>,
    wall: Timestamp,
    now: Monotonic,
) -> Result<(Initiation, Waiting), Error> {
    let clove = Clove {
        delivery: Delivery::Local,
        message,
    };
    initiate_cloves_with_variant(identity, responder, variant, &[clove], wall, now)
}
/// Pin the responder static key and send explicit cloves in the NS payload
/// (for example a local LeaseSet DatabaseStore followed by the data clove).
pub fn initiate_cloves(
    identity: &Private,
    responder: &Public,
    cloves: &[Clove<'_>],
    wall: Timestamp,
    now: Monotonic,
) -> Result<(Initiation, Waiting), Error> {
    initiate_cloves_with_variant(identity, responder, None, cloves, wall, now)
}
/// PQ-hybrid version of [`initiate_cloves`].
pub fn initiate_cloves_with_variant(
    identity: &Private,
    responder: &Public,
    variant: Option<MlKemVariant>,
    cloves: &[Clove<'_>],
    wall: Timestamp,
    now: Monotonic,
) -> Result<(Initiation, Waiting), Error> {
    let pq_frame = variant.map_or(0, |v| v.public_key_len() + 16);
    let plain = payload_cloves(cloves, wall, 4 + 32 + pq_frame + 48 + 16)?;
    let (ephemeral, representative) = fresh()?;
    let public = ephemeral.public_key();
    let mut state = start_with_variant(responder, &public, variant);
    mix(&mut state, &ephemeral, responder)?;
    let mut pq_cipher = None;
    let mut pq_private = None;
    if let Some(variant) = variant {
        let private = MlKemPrivateKey::generate(variant).map_err(|_| Error::Entropy)?;
        let key = private.public_key().as_bytes().to_vec();
        let frame = state
            .encrypt_and_hash(&key)
            .map_err(|_| Error::Authentication)?;
        pq_cipher = Some(frame);
        pq_private = Some(private);
    }
    let encrypted_static = state
        .encrypt_and_hash(identity.public_key().as_bytes())
        .map_err(|_| Error::Authentication)?;
    mix(&mut state, identity, responder)?;
    let payload = state
        .encrypt_and_hash(&plain)
        .map_err(|_| Error::Authentication)?;
    let tags = reply_tags(&state)?;
    Ok((
        Initiation {
            representative,
            ephemeral: public,
            pq_cipher,
            encrypted_static,
            payload,
            pq_variant: variant,
        },
        Waiting {
            tags,
            identity: Private::from_bytes(&identity.to_bytes()),
            ephemeral,
            state,
            started: now,
            pq_private,
            pq_variant: variant,
        },
    ))
}
impl Listener {
    /// Keep one replay window per static key. Authorize the initiator's
    /// expected key independently before accepting any first-flight clove.
    pub fn new(identity: Private) -> Self {
        Self {
            identity,
            seen: BTreeMap::new(),
            last: Timestamp::from_millis(0),
            clock: Monotonic::from_micros(0),
        }
    }
    /// Validate a standard first flight from `expected` and decrypt its payload.
    ///
    /// Enforces monotonic clocks, bounded replay state, field lengths, sender
    /// authentication and payload freshness before returning [`Accepted`] and
    /// the closure's decoded message. A failed attempt does not record a replay
    /// entry.
    pub fn accept<T>(
        &mut self,
        first: &Initiation,
        expected: &Public,
        wall: Timestamp,
        now: Monotonic,
        consume: impl FnOnce(Message<'_>) -> T,
    ) -> Result<(Accepted, T), Error> {
        self.accept_with_variant(first, expected, None, wall, now, consume)
    }

    /// Accept a first flight parsed for the selected hybrid variant.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_with_variant<T>(
        &mut self,
        first: &Initiation,
        expected: &Public,
        variant: Option<MlKemVariant>,
        wall: Timestamp,
        now: Monotonic,
        consume: impl FnOnce(Message<'_>) -> T,
    ) -> Result<(Accepted, T), Error> {
        if first.pq_variant != variant {
            return Err(Error::Length);
        }
        if wall < self.last || now < self.clock {
            return Err(Error::Time);
        }
        self.last = wall;
        self.clock = now;
        self.seen.retain(|_, end| wall.seconds() <= *end);
        if self.seen.contains_key(first.ephemeral.as_bytes()) {
            return Err(Error::Authentication);
        }
        if self.seen.len() >= 256 {
            return Err(Error::Capacity);
        }
        let expected_pq_frame = variant.map_or(0, |v| v.public_key_len() + 16);
        let expected_payload_max = MAX_PAYLOAD.saturating_sub(84 + expected_pq_frame);
        if first.encrypted_static.len() != 48
            || first.payload.len() > expected_payload_max
            || first.pq_cipher.as_ref().map_or(0, Vec::len) != expected_pq_frame
        {
            return Err(Error::Length);
        }
        let mut state = start_with_variant(&self.identity.public_key(), &first.ephemeral, variant);
        mix(&mut state, &self.identity, &first.ephemeral)?;
        let mut pq_remote = None;
        if let Some(variant) = variant {
            let frame = first.pq_cipher.as_ref().ok_or(Error::Length)?;
            let key = state
                .decrypt_and_hash(frame)
                .map_err(|_| Error::Authentication)?;
            pq_remote =
                Some(MlKemPublicKey::from_bytes(variant, &key).map_err(|_| Error::Authentication)?);
        }
        let sender = Zeroizing::new(
            state
                .decrypt_and_hash(&first.encrypted_static)
                .map_err(|_| Error::Authentication)?,
        );
        if sender.as_slice() != expected.as_bytes() {
            return Err(Error::Authentication);
        }
        mix(&mut state, &self.identity, expected)?;
        let plain = Zeroizing::new(
            state
                .decrypt_and_hash(&first.payload)
                .map_err(|_| Error::Authentication)?,
        );
        let (date, message) =
            oneway::handshake_local(&plain, wall).map_err(|_| Error::Authentication)?;
        let date = date.ok_or(Error::Time)?;
        self.seen
            .insert(*first.ephemeral.as_bytes(), u64::from(date) + 60);
        Ok((
            Accepted {
                peer: *expected,
                ephemeral: first.ephemeral,
                state,
                started: now,
                pq_remote,
                pq_variant: variant,
            },
            consume(message),
        ))
    }
}
impl Accepted {
    /// One reply only. Dropping this object abandons the exchange.
    pub fn respond(
        self,
        message: Message<'_>,
        session: SessionId,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<(Reply, Existing), Error> {
        self.respond_with_window(message, session, wall, now, DEFAULT_RECEIVE_WINDOW)
    }
    /// Respond using a bounded configured receive tag window.
    pub fn respond_with_window(
        self,
        message: Message<'_>,
        session: SessionId,
        wall: Timestamp,
        now: Monotonic,
        window: usize,
    ) -> Result<(Reply, Existing), Error> {
        let (tag, _) = reply_chain(&self.state).take()?;
        self.respond_at_with_window(tag, message, session, wall, now, window)
    }
    #[cfg(test)]
    fn respond_at(
        self,
        tag: [u8; 8],
        message: Message<'_>,
        session: SessionId,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<(Reply, Existing), Error> {
        self.respond_at_with_window(tag, message, session, wall, now, DEFAULT_RECEIVE_WINDOW)
    }
    fn respond_at_with_window(
        mut self,
        tag: [u8; 8],
        message: Message<'_>,
        session: SessionId,
        wall: Timestamp,
        now: Monotonic,
        window: usize,
    ) -> Result<(Reply, Existing), Error> {
        timely(self.started, now)?;
        let reply_pq_frame = self.pq_variant.map_or(0, |v| v.ciphertext_len() + 16);
        let plain = payload(message, wall, 4 + 8 + 32 + reply_pq_frame + 16 + 16)?;
        let (ephemeral, representative) = fresh()?;
        let public = ephemeral.public_key();
        let state = &mut self.state;
        state.mix_hash(&tag);
        state.mix_hash(public.as_bytes());
        mix(state, &ephemeral, &self.ephemeral)?;
        let mut pq_cipher = None;
        if let Some(variant) = self.pq_variant {
            let public = self.pq_remote.as_ref().ok_or(Error::Authentication)?;
            let (ciphertext, shared) = public.encapsulate().map_err(|_| Error::Entropy)?;
            let frame = state
                .encrypt_and_hash(&ciphertext)
                .map_err(|_| Error::Authentication)?;
            state.mix_key(&shared);
            if ciphertext.len() + 16 != variant.ciphertext_len() + 16 {
                return Err(Error::Length);
            }
            pq_cipher = Some(frame);
        }
        mix(state, &ephemeral, &self.peer)?;
        let proof = state
            .encrypt_and_hash(&[])
            .map_err(|_| Error::Authentication)?;
        let payload = aead_encrypt(
            &attachment(state),
            &[0; 12],
            &state.handshake_hash(),
            &plain,
        )
        .map_err(|_| Error::Authentication)?;
        let established = Existing::new_with_window(
            Zeroizing::new(state.chaining_key()),
            Role::Responder,
            session,
            now,
            window,
        )?;
        Ok((
            Reply {
                tag,
                representative,
                ephemeral: public,
                pq_cipher,
                proof,
                payload,
                pq_variant: self.pq_variant,
            },
            established,
        ))
    }
}
impl Waiting {
    pub(crate) fn tags(&self) -> &[[u8; 8]; REPLY_WINDOW] {
        &self.tags
    }
    /// Whether `tag` is one of this pending handshake's expected reply tags.
    pub fn matches_tag(&self, tag: [u8; 8]) -> bool {
        self.tags.contains(&tag)
    }
    /// A failed attempt consumes this pending handshake. Restart with a new
    /// ephemeral instead of retrying a modified transcript.
    pub fn finish<T>(
        self,
        reply: &Reply,
        session: SessionId,
        wall: Timestamp,
        now: Monotonic,
        consume: impl FnOnce(Message<'_>) -> T,
    ) -> Result<(Existing, T), Error> {
        self.finish_with_window(reply, session, wall, now, DEFAULT_RECEIVE_WINDOW, consume)
    }
    /// Finish the handshake with a bounded configured receive tag window.
    pub fn finish_with_window<T>(
        self,
        reply: &Reply,
        session: SessionId,
        wall: Timestamp,
        now: Monotonic,
        window: usize,
        consume: impl FnOnce(Message<'_>) -> T,
    ) -> Result<(Existing, T), Error> {
        self.complete_with_window(reply, session, wall, now, window, |established, message| {
            Ok((established, consume(message)))
        })
    }
    pub(crate) fn complete<T>(
        self,
        reply: &Reply,
        session: SessionId,
        wall: Timestamp,
        now: Monotonic,
        commit: impl FnOnce(Existing, Message<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.complete_with_window(reply, session, wall, now, DEFAULT_RECEIVE_WINDOW, commit)
    }
    pub(crate) fn complete_with_window<T>(
        mut self,
        reply: &Reply,
        session: SessionId,
        wall: Timestamp,
        now: Monotonic,
        window: usize,
        commit: impl FnOnce(Existing, Message<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        timely(self.started, now)?;
        let state = &mut self.state;
        let expected_reply_pq_frame = self.pq_variant.map_or(0, |v| v.ciphertext_len() + 16);
        if reply.pq_variant != self.pq_variant
            || reply.proof.len() != 16
            || reply.payload.len() > MAX_PAYLOAD - 60
            || reply.pq_cipher.as_ref().map_or(0, Vec::len) != expected_reply_pq_frame
        {
            return Err(Error::Length);
        }
        if !self.tags.contains(&reply.tag) {
            return Err(Error::Authentication);
        }
        state.mix_hash(&reply.tag);
        state.mix_hash(reply.ephemeral.as_bytes());
        mix(state, &self.ephemeral, &reply.ephemeral)?;
        if let Some(variant) = self.pq_variant {
            let frame = reply.pq_cipher.as_ref().ok_or(Error::Length)?;
            let ciphertext = state
                .decrypt_and_hash(frame)
                .map_err(|_| Error::Authentication)?;
            let private = self.pq_private.as_ref().ok_or(Error::Authentication)?;
            let shared = private
                .decapsulate(&ciphertext)
                .map_err(|_| Error::Authentication)?;
            let _ = variant;
            state.mix_key(&shared);
        }
        mix(state, &self.identity, &reply.ephemeral)?;
        state
            .decrypt_and_hash(&reply.proof)
            .map_err(|_| Error::Authentication)?;
        let plain = Zeroizing::new(
            aead_decrypt(
                &attachment(state),
                &[0; 12],
                &state.handshake_hash(),
                &reply.payload,
            )
            .map_err(|_| Error::Authentication)?,
        );
        let (date, message) =
            oneway::handshake_local(&plain, wall).map_err(|_| Error::Authentication)?;
        date.ok_or(Error::Time)?;
        let established = Existing::new_with_window(
            Zeroizing::new(state.chaining_key()),
            Role::Initiator,
            session,
            now,
            window,
        )?;
        commit(established, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghosts_i2p_core::wire::MessageId;
    use ghosts_i2p_protocol::i2np::Kind;
    const WALL: Timestamp = Timestamp::from_millis(100_000);
    const T: Monotonic = Monotonic::from_micros(0);
    fn message() -> Message<'static> {
        Message::new(
            Kind::Data,
            MessageId::new(1),
            Timestamp::from_millis(200_000),
            &[0; 4],
        )
        .unwrap()
    }
    #[test]
    fn reply_window_uses_actual_tag_and_retires_siblings() {
        use crate::garlic::replies::Replies;
        use crate::ratchet::existing::table::Table;
        let alice = Private::from_bytes(&[5; 32]);
        let bob = Private::from_bytes(&[9; 32]);
        let peer = bob.public_key();
        let mut listener = Listener::new(bob);
        for index in [1, 11, 12] {
            let mut q = Replies::new(&alice, T);
            let mut table = Table::default();
            let wire = q.begin(&peer, message(), 512, WALL, T).unwrap();
            let outer =
                Message::new(Kind::Garlic, MessageId::new(2), message().expires(), &wire).unwrap();
            let first = Initiation::parse(&outer, WALL).unwrap();
            let (accepted, _) = listener
                .accept(&first, &alice.public_key(), WALL, T, |_| ())
                .unwrap();
            let mut chain = reply_chain(&accepted.state);
            let (initial, _) = chain.take().unwrap();
            let mut tag = initial;
            for _ in 0..index {
                tag = chain.take().unwrap().0;
            }
            // Model a later reply as the only encryption for this exchange.
            let (reply, _) = accepted
                .respond_at(tag, message(), SessionId::MIN, WALL, T)
                .unwrap();
            let mut bytes = reply.encode(512).unwrap();
            let mut deliver = |raw: &[u8]| {
                let msg = Message::new(Kind::Garlic, MessageId::new(3), message().expires(), raw)
                    .unwrap();
                q.open(&mut table, &msg, SessionId::MIN, WALL, T, |sender, m| {
                    sender == peer && m.id() == message().id()
                })
            };
            if index == 12 {
                assert_eq!(deliver(&bytes), Err(Error::Authentication));
                assert!(q.cancel(&peer));
            } else {
                assert_eq!(deliver(&bytes), Ok(true));
                bytes[4..12].copy_from_slice(&initial);
                assert_eq!(deliver(&bytes), Err(Error::Authentication));
                assert!(!q.cancel(&peer));
            }
        }
    }
    #[test]
    fn tampered_initiation_cannot_dispatch_or_poison_replay_cache() {
        let alice = Private::from_bytes(&[5; 32]);
        let bob = Private::from_bytes(&[9; 32]);
        let (mut first, _) = initiate(&alice, &bob.public_key(), message(), WALL, T).unwrap();
        let mut listener = Listener::new(bob);
        let mut try_first = |first: &Initiation| {
            listener
                .accept(first, &alice.public_key(), WALL, T, |_| panic!())
                .err()
        };
        first.encrypted_static[47] ^= 1;
        assert_eq!(try_first(&first), Some(Error::Authentication));
        first.encrypted_static[47] ^= 1;
        first.payload[0] ^= 1;
        assert_eq!(try_first(&first), Some(Error::Authentication));
        first.payload[0] ^= 1;
        listener
            .accept(&first, &alice.public_key(), WALL, T, |_| ())
            .unwrap();
        assert_eq!(
            listener
                .accept(&first, &alice.public_key(), WALL, T, |_| panic!())
                .err(),
            Some(Error::Authentication)
        );
    }
    #[test]
    fn each_reply_section_is_bound_to_the_transcript() {
        let alice = Private::from_bytes(&[5; 32]);
        let bob = Private::from_bytes(&[9; 32]);
        let public = bob.public_key();
        let mut listener = Listener::new(bob);
        for i in 0..5 {
            let (first, pending) = initiate(&alice, &public, message(), WALL, T).unwrap();
            let (accepted, _) = listener
                .accept(&first, &alice.public_key(), WALL, T, |_| ())
                .unwrap();
            let (mut reply, _) = accepted
                .respond(message(), SessionId::MIN, WALL, T)
                .unwrap();
            match i {
                0 => reply.tag[0] ^= 1,
                1 => reply.ephemeral = alice.public_key(),
                2 => reply.proof[15] ^= 1,
                3 => reply.payload[0] ^= 1,
                _ => {
                    reply.proof.pop();
                }
            }
            assert!(
                pending
                    .finish(&reply, SessionId::MIN, WALL, T, |_| panic!())
                    .is_err()
            );
        }
    }
    #[test]
    fn stale_or_unexpected_static_key_cannot_admit_first_flight() {
        let alice = Private::from_bytes(&[5; 32]);
        let bob = Private::from_bytes(&[9; 32]);
        let (first, _) = initiate(&alice, &bob.public_key(), message(), WALL, T).unwrap();
        let wrong = bob.public_key();
        let mut listener = Listener::new(bob);
        assert_eq!(
            listener.accept(&first, &wrong, WALL, T, |_| panic!()).err(),
            Some(Error::Authentication)
        );
        let late = Timestamp::from_millis(161_000);
        assert_eq!(
            listener
                .accept(&first, &alice.public_key(), late, T, |_| panic!())
                .err(),
            Some(Error::Authentication)
        );
        assert_eq!(
            listener
                .accept(&first, &alice.public_key(), WALL, T, |_| panic!())
                .err(),
            Some(Error::Time)
        );
        assert_eq!(
            initiate(&alice, &Public::from_bytes([0; 32]), message(), WALL, T).err(),
            Some(Error::InvalidKey)
        );
    }
}
