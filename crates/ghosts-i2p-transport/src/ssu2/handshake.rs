//! Offline SSU2 handshake: SessionRequest, SessionCreated, SessionConfirmed
//! and Retry on token mismatch, for standard X25519 (version 2) and ML-KEM
//! hybrid versions 3/4.
//!
//! # Overview
//!
//! SSU2 runs over UDP, so each handshake message is a complete datagram. The
//! initiator sends a masked `SessionRequest` carrying a token; when the
//! responder's token is wrong it replies with `Retry` so the initiator repeats
//! the request with the new token. Otherwise the responder returns
//! `SessionCreated` and the initiator finishes with `SessionConfirmed`, after
//! which [`Established::data_phase`] yields directional packet streams.
//!
//! Versions 3 and 4 insert ML-KEM-512/768 encapsulation frames into the same
//! three-flight transcript. Version 2 is standard X25519-only.
//!
//! # Scope and caller responsibilities
//!
//! This module opens no sockets and owns no token table or server dispatch.
//! Inputs are full datagrams from an explicit peer; the caller supplies signed
//! RouterInfo records and never relies on implicit state. SessionConfirmed
//! fragmentation and TokenRequest/extension negotiation are outside this
//! module; callers enforce packet/MTU budgets before handing bytes in.
use super::{
    blocks::{self, Block},
    packet::{self, Endpoint, Error, Receiver, Role, Sender},
};
use ghosts_i2p_core::{time::Timestamp, wire::RouterHash};
use ghosts_i2p_crypto::{
    ml_kem::{MlKemPrivateKey, MlKemPublicKey, MlKemVariant},
    modern::{
        rng::random_array,
        x25519::{X25519Private, X25519Public},
    },
    noise::{SymmetricState, init_noise_xk_ssu2, init_noise_xk_ssu2_mlkem},
    symmetric::{
        chacha::{aead_decrypt, aead_encrypt, chacha20_xor_with_counter},
        kdf::hkdf_sha256,
        nonce::noise_nonce,
    },
};
use ghosts_i2p_protocol::router_info::{RouterInfo, Transport, TransportKeys};
use std::{net::SocketAddr, time::Duration};
use zeroize::Zeroizing;

/// Default SSU2 handshake version used when no explicit version is selected
/// (standard X25519 without ML-KEM).
pub const VERSION: u8 = 2;
const REQUEST: u8 = 0;
const CREATED: u8 = 1;
const CONFIRMED: u8 = 2;
const RETRY: u8 = 9;
const CLOCK_SKEW_SECONDS: u64 = 60;
const MAX_PACKET: usize = 1500;
/// Reference `m_MaxPayloadSize` (1420) minus the 48-byte header/part budget.
const BLOCK_BUDGET: usize = 1372;
const RI_AGE: Duration = Duration::from_secs(27 * 3600);
const CONFIRMED_RI_AGE: Duration = Duration::from_secs(90 * 60);
const RI_SKEW: Duration = Duration::from_secs(120);

struct PeerInfo {
    id: RouterHash,
    static_key: [u8; 32],
    intro_key: [u8; 32],
    record: Vec<u8>,
}

fn descriptor(
    raw: &[u8],
    network: u8,
    now: Timestamp,
    expected_static: Option<[u8; 32]>,
    max_age: Duration,
    check_reserved: bool,
) -> Result<PeerInfo, Error> {
    if network == 0 {
        return Err(Error::Identity);
    }
    let info = RouterInfo::parse(raw).map_err(|_| Error::Identity)?;
    info.verify_envelope(network, now, max_age, RI_SKEW)
        .map_err(|_| Error::Identity)?;
    let id = RouterHash::from_bytes(*info.identity().ident_hash().as_bytes());
    for address in info.addresses() {
        if address.transport != Transport::Ssu2 {
            continue;
        }
        let checked = address
            .check_with_reserved_policy(now, check_reserved)
            .map_err(|_| Error::Identity)?;
        if expected_static.is_some_and(|key| key != checked.static_key) {
            continue;
        }
        let TransportKeys::Ssu2 { intro_key, .. } = checked.keys else {
            continue;
        };
        return Ok(PeerInfo {
            id,
            static_key: checked.static_key,
            intro_key,
            record: raw.to_vec(),
        });
    }
    Err(Error::Identity)
}

fn dh(noise: &mut SymmetricState, private: &X25519Private, public: [u8; 32]) -> Result<(), Error> {
    if public[31] & 0x80 != 0 || public == [0; 32] {
        return Err(Error::Agreement);
    }
    let secret = private
        .diffie_hellman(&X25519Public::from_bytes(public))
        .ok_or(Error::Agreement)?;
    noise.mix_key(secret.as_bytes());
    Ok(())
}

fn packet_header(connection: [u8; 8], number: [u8; 4], kind: u8, flags: [u8; 3]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&connection);
    out[8..12].copy_from_slice(&number);
    out[12] = kind;
    out[13..].copy_from_slice(&flags);
    out
}

fn mix_header_pair(state: &mut SymmetricState, header: &[u8; 16], header_x_first: &[u8]) {
    let mut pair = [0u8; 32];
    pair[..16].copy_from_slice(header);
    pair[16..].copy_from_slice(header_x_first);
    state.mix_hash(&pair);
}

fn mask_half(header: &mut [u8], key: &[u8; 32], nonce: &[u8]) {
    let nonce: &[u8; 12] = nonce.try_into().expect("12-byte nonce");
    chacha20_xor_with_counter(key, 1, nonce, header);
}

fn unmask_both(raw: &[u8; 16], key: &[u8; 32], ciphertext: &[u8]) -> [u8; 16] {
    let tail: &[u8] = &ciphertext[ciphertext.len() - 24..];
    let mut out = *raw;
    mask_half(&mut out[..8], key, &tail[..12]);
    mask_half(&mut out[8..], key, &tail[12..]);
    out
}

fn unmask_split(
    raw: &[u8; 16],
    first: &[u8; 32],
    second: &[u8; 32],
    ciphertext: &[u8],
) -> [u8; 16] {
    let tail: &[u8] = &ciphertext[ciphertext.len() - 24..];
    let mut out = *raw;
    mask_half(&mut out[..8], first, &tail[..12]);
    mask_half(&mut out[8..], second, &tail[12..]);
    out
}

fn mask_header(header: &mut [u8; 16], first: &[u8; 32], second: &[u8; 32], ciphertext: &[u8]) {
    let tail: &[u8] = &ciphertext[ciphertext.len() - 24..];
    mask_half(&mut header[..8], first, &tail[..12]);
    mask_half(&mut header[8..], second, &tail[12..]);
}

fn xor_header_x(bytes: &mut [u8], key: &[u8; 32]) {
    let zero = [0u8; 12];
    chacha20_xor_with_counter(key, 1, &zero, bytes);
}

fn datetime_block(now: Timestamp) -> Result<Vec<u8>, Error> {
    let secs = u32::try_from(now.millis().saturating_add(500) / 1000).map_err(|_| Error::Clock)?;
    Ok(blocks::datetime(secs))
}

fn padding_block(padding: usize) -> Result<Vec<u8>, Error> {
    blocks::padding(padding).map_err(|_| Error::Length)
}

fn validate_datetime(secs: u32, now: Timestamp) -> Result<(), Error> {
    if now.seconds().abs_diff(u64::from(secs)) > CLOCK_SKEW_SECONDS {
        return Err(Error::Clock);
    }
    Ok(())
}

fn check_blocks<'a>(plain: &'a [u8], now: Timestamp) -> Result<Vec<Block<'a>>, Error> {
    if plain.is_empty() || plain.len() > BLOCK_BUDGET {
        return Err(Error::Length);
    }
    let blocks = blocks::decode(plain).map_err(|_| Error::Block)?;
    for block in &blocks {
        match block {
            Block::DateTime(secs) => validate_datetime(*secs, now)?,
            Block::Termination { .. } => return Err(Error::Block),
            _ => {}
        }
    }
    Ok(blocks)
}

fn derive_header_key(chain: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf_sha256(chain, &[], label, &mut out).expect("fixed HKDF output");
    out
}

/// SSU2 version to ML-KEM mapping (2 = standard X25519, 3 = ML-KEM-512,
/// 4 = ML-KEM-768).
pub fn mlkem_variant_for_version(version: u8) -> Result<Option<MlKemVariant>, Error> {
    match version {
        2 => Ok(None),
        3 => Ok(Some(MlKemVariant::MlKem512)),
        4 => Ok(Some(MlKemVariant::MlKem768)),
        _ => Err(Error::Unsupported),
    }
}

fn init_noise(version: u8, static_key: &[u8; 32]) -> Result<SymmetricState, Error> {
    match mlkem_variant_for_version(version)? {
        Some(variant) => init_noise_xk_ssu2_mlkem(variant, static_key).ok_or(Error::Unsupported),
        None => Ok(init_noise_xk_ssu2(static_key)),
    }
}

/// Handshake output. The final chaining key feeds [`packet::data_phase`].
pub struct Established {
    /// Which side of the handshake this endpoint is (initiator or responder).
    pub role: Role,
    /// Local introductory key hash and connection identifier.
    pub local: Endpoint,
    /// Remote introductory key hash and connection identifier.
    pub remote: Endpoint,
    /// Final Noise chaining key in zeroizing storage; used to derive data keys.
    pub chain: Zeroizing<[u8; 32]>,
    /// Router hash of the authenticated peer.
    pub remote_id: RouterHash,
    /// Advertised peer wall-clock seconds from the authenticated handshake.
    pub remote_datetime: Option<u32>,
}
impl Established {
    /// Create the authenticated directional data streams. The initiator starts
    /// at packet number 1 after SessionConfirmed; the responder starts at 0.
    pub fn data_phase(self) -> (Sender, Receiver) {
        let first = match self.role {
            Role::Initiator => 1,
            Role::Responder => 0,
        };
        packet::data_phase(self.chain, self.role, self.local, self.remote, first)
    }
    /// Return the peer's RouterHash after successful authentication.
    pub fn remote_id(&self) -> RouterHash {
        self.remote_id
    }
}

/// What the initiator should send next after an incoming reply.
pub enum InitiatorReply {
    /// The responder rejected the token: send this new `SessionRequest`.
    Retry(Vec<u8>),
    /// The responder authenticated: send `SessionConfirmed`, keep the
    /// established session state for the data phase.
    Confirmed {
        /// Serialized `SessionConfirmed` datagram to send to the peer.
        packet: Vec<u8>,
        /// Authenticated handshake endpoints and data-phase key material.
        established: Established,
    },
}

/// Initiator-side SSU2 handshake state after building `SessionRequest`.
///
/// Feed incoming datagrams to [`Self::open_reply`] until it returns
/// [`InitiatorReply::Confirmed`].
pub struct Initiator {
    local_private: X25519Private,
    local_record: Vec<u8>,
    local_static_public: [u8; 32],
    local_intro: [u8; 32],
    local_connection: [u8; 8],
    remote_connection: [u8; 8],
    remote_id: RouterHash,
    remote_static: [u8; 32],
    remote_intro: [u8; 32],
    network: u8,
    version: u8,
    noise: SymmetricState,
    ephemeral: X25519Private,
    pq_private: Option<Box<MlKemPrivateKey>>,
    padding: usize,
}

impl Initiator {
    /// Build the first SessionRequest with the supplied opaque token (zero
    /// when none is cached). The initiator starts with a fresh ephemeral and
    /// random connection identifiers.
    pub fn start(
        local_private: &X25519Private,
        local_record: &[u8],
        remote_record: &[u8],
        network: u8,
        now: Timestamp,
        token: [u8; 8],
        padding: usize,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::start_inner(
            local_private,
            local_record,
            remote_record,
            network,
            now,
            token,
            padding,
            VERSION,
            true,
        )
    }

    /// Start an SSU2 handshake with an explicit protocol version: 2 (standard
    /// X25519), 3 (ML-KEM-512 hybrid), or 4 (ML-KEM-768 hybrid).
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_version(
        local_private: &X25519Private,
        local_record: &[u8],
        remote_record: &[u8],
        network: u8,
        now: Timestamp,
        token: [u8; 8],
        padding: usize,
        version: u8,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::start_inner(
            local_private,
            local_record,
            remote_record,
            network,
            now,
            token,
            padding,
            version,
            true,
        )
    }

    /// Like [`Self::start`] with an explicit reserved-address policy.
    ///
    /// `check_reserved = true` rejects private/loopback advertised endpoints;
    /// `false` permits them for controlled loopback tests.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_reserved_policy(
        local_private: &X25519Private,
        local_record: &[u8],
        remote_record: &[u8],
        network: u8,
        now: Timestamp,
        token: [u8; 8],
        padding: usize,
        check_reserved: bool,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::start_inner(
            local_private,
            local_record,
            remote_record,
            network,
            now,
            token,
            padding,
            VERSION,
            check_reserved,
        )
    }

    /// Start an SSU2 handshake with both an explicit protocol version and
    /// reserved-address policy.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_reserved_policy_and_version(
        local_private: &X25519Private,
        local_record: &[u8],
        remote_record: &[u8],
        network: u8,
        now: Timestamp,
        token: [u8; 8],
        padding: usize,
        version: u8,
        check_reserved: bool,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::start_inner(
            local_private,
            local_record,
            remote_record,
            network,
            now,
            token,
            padding,
            version,
            check_reserved,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_inner(
        local_private: &X25519Private,
        local_record: &[u8],
        remote_record: &[u8],
        network: u8,
        now: Timestamp,
        token: [u8; 8],
        padding: usize,
        version: u8,
        check_reserved: bool,
    ) -> Result<(Self, Vec<u8>), Error> {
        let _ = mlkem_variant_for_version(version)?;
        let local_public = *local_private.public_key().as_bytes();
        let local = descriptor(
            local_record,
            network,
            now,
            Some(local_public),
            RI_AGE,
            check_reserved,
        )?;
        let remote = descriptor(remote_record, network, now, None, RI_AGE, check_reserved)?;
        if local.id == remote.id || local.static_key == remote.static_key {
            return Err(Error::Identity);
        }
        let mut source = [0u8; 8];
        let mut dest = [0u8; 8];
        for _ in 0..4 {
            source = random_array().map_err(|_| Error::Entropy)?;
            dest = random_array().map_err(|_| Error::Entropy)?;
            if source != [0; 8] && dest != [0; 8] && source != dest {
                break;
            }
        }
        if source == [0; 8] || dest == [0; 8] || source == dest {
            return Err(Error::Entropy);
        }
        let ephemeral = X25519Private::generate().map_err(|_| Error::Entropy)?;
        let mut initiator = Self {
            local_private: X25519Private::from_bytes(&local_private.to_bytes()),
            local_record: local.record,
            local_static_public: local_public,
            local_intro: local.intro_key,
            local_connection: source,
            remote_connection: dest,
            remote_id: remote.id,
            remote_static: remote.static_key,
            remote_intro: remote.intro_key,
            network,
            version,
            noise: init_noise_xk_ssu2(&remote.static_key),
            ephemeral,
            pq_private: None,
            padding,
        };
        let packet = initiator.build_request(token, now)?;
        Ok((initiator, packet))
    }

    fn build_request(&mut self, token: [u8; 8], now: Timestamp) -> Result<Vec<u8>, Error> {
        self.noise = init_noise(self.version, &self.remote_static)?;
        if self.version > 2 {
            // SSU2 PQ mixes the responder identity hash after the static key.
            self.noise.mix_hash(self.remote_id.as_bytes());
        }
        let x = *self.ephemeral.public_key().as_bytes();
        let number: [u8; 4] = random_array().map_err(|_| Error::Entropy)?;
        let header = packet_header(
            self.remote_connection,
            number,
            REQUEST,
            [self.version, self.network, 0],
        );
        let mut header_x = [0u8; 48];
        header_x[..8].copy_from_slice(&self.local_connection);
        header_x[8..16].copy_from_slice(&token);
        header_x[16..].copy_from_slice(&x);
        mix_header_pair(&mut self.noise, &header, &header_x[..16]);
        self.noise.mix_hash(&x);
        dh(&mut self.noise, &self.ephemeral, self.remote_static)?;
        let mut ciphertext = Vec::new();
        if let Some(variant) = mlkem_variant_for_version(self.version)? {
            let private = MlKemPrivateKey::generate(variant).map_err(|_| Error::Entropy)?;
            let public = private.public_key().as_bytes().to_vec();
            let frame = self
                .noise
                .encrypt_and_hash(&public)
                .map_err(|_| Error::Authentication)?;
            self.pq_private = Some(Box::new(private));
            ciphertext.extend_from_slice(&frame);
        } else {
            self.pq_private = None;
        }
        let mut plain = datetime_block(now)?;
        plain.extend_from_slice(&padding_block(self.padding)?);
        if plain.len() > BLOCK_BUDGET {
            return Err(Error::Length);
        }
        let block_cipher = self
            .noise
            .encrypt_and_hash(&plain)
            .map_err(|_| Error::Authentication)?;
        ciphertext.extend_from_slice(&block_cipher);
        let mut masked = header;
        mask_header(
            &mut masked,
            &self.remote_intro,
            &self.remote_intro,
            &ciphertext,
        );
        xor_header_x(&mut header_x, &self.remote_intro);
        let mut out = Vec::with_capacity(16 + 48 + ciphertext.len());
        out.extend_from_slice(&masked);
        out.extend_from_slice(&header_x);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    fn accept_retry(
        &mut self,
        retry_header: [u8; 16],
        packet: &[u8],
        now: Timestamp,
    ) -> Result<InitiatorReply, Error> {
        let mut header_x: [u8; 16] = packet[16..32].try_into().expect("checked header");
        xor_header_x(&mut header_x, &self.remote_intro);
        if header_x[..8] != self.remote_connection {
            return Err(Error::Header);
        }
        let token: [u8; 8] = header_x[8..16].try_into().expect("token");
        if token == [0; 8] {
            return Err(Error::Token);
        }
        let number = u32::from_be_bytes(retry_header[8..12].try_into().expect("number"));
        let mut aad = [0u8; 32];
        aad[..16].copy_from_slice(&retry_header);
        aad[16..].copy_from_slice(&header_x);
        let plain = aead_decrypt(
            &self.remote_intro,
            &noise_nonce(number.into()),
            &aad,
            &packet[32..],
        )
        .map_err(|_| Error::Authentication)?;
        let _ = check_blocks(&plain, now)?;
        self.ephemeral = X25519Private::generate().map_err(|_| Error::Entropy)?;
        let request = self.build_request(token, now)?;
        Ok(InitiatorReply::Retry(request))
    }

    /// Classify and process a reply: a token-mismatch Retry produces a new
    /// SessionRequest; a valid SessionCreated produces SessionConfirmed and the
    /// data-phase key material.
    pub fn open_reply(&mut self, packet: &[u8], now: Timestamp) -> Result<InitiatorReply, Error> {
        if packet.len() < 48 || packet.len() > MAX_PACKET {
            return Err(Error::Length);
        }
        let raw: [u8; 16] = packet[..16].try_into().expect("checked header");
        let kh2 = derive_header_key(&self.noise.chaining_key(), b"SessCreateHeader");
        let created = unmask_split(&raw, &self.remote_intro, &kh2, &packet[16..]);
        let created_candidate = created[12] == CREATED
            && created[13] == self.version
            && created[14] == self.network
            && created[..8] == self.local_connection;
        if !created_candidate {
            let retry = unmask_both(&raw, &self.remote_intro, &packet[16..]);
            if retry[12] != RETRY
                || retry[13] != self.version
                || retry[14] != self.network
                || retry[..8] != self.local_connection
            {
                return Err(Error::Header);
            }
            return self.accept_retry(retry, packet, now);
        }
        if packet.len() < 80 {
            return Err(Error::Length);
        }
        let mut header_x: [u8; 48] = packet[16..64].try_into().expect("checked header");
        xor_header_x(&mut header_x, &kh2);
        if created[..8] != self.local_connection
            || header_x[..8] != self.remote_connection
            || header_x[8..16] != [0; 8]
        {
            return Err(Error::Header);
        }
        let y: [u8; 32] = header_x[16..48].try_into().expect("ephemeral key");
        mix_header_pair(&mut self.noise, &created, &header_x[..16]);
        self.noise.mix_hash(&y);
        dh(&mut self.noise, &self.ephemeral, y)?;
        let mut offset = 64usize;
        if let Some(variant) = mlkem_variant_for_version(self.version)? {
            let ct_len = variant.ciphertext_len();
            let end = offset.checked_add(ct_len + 16).ok_or(Error::Length)?;
            if end > packet.len() {
                return Err(Error::Length);
            }
            let ciphertext = self
                .noise
                .decrypt_and_hash(&packet[offset..end])
                .map_err(|_| Error::Authentication)?;
            let private = self.pq_private.as_deref().ok_or(Error::Authentication)?;
            let shared = private
                .decapsulate(&ciphertext)
                .map_err(|_| Error::Authentication)?;
            self.noise.mix_key(&shared);
            offset = end;
        }
        let plain = self
            .noise
            .decrypt_and_hash(&packet[offset..])
            .map_err(|_| Error::Authentication)?;
        let blocks = check_blocks(&plain, now)?;
        let remote_datetime = blocks.iter().find_map(|block| match block {
            Block::DateTime(seconds) => Some(*seconds),
            _ => None,
        });

        let kh2c = derive_header_key(&self.noise.chaining_key(), b"SessionConfirmed");
        let header = packet_header(self.remote_connection, [0; 4], CONFIRMED, [1, 0, 0]);
        self.noise.mix_hash(&header);
        let static_public = self.local_static_public;
        let static_cipher = self
            .noise
            .encrypt_and_hash(&static_public)
            .map_err(|_| Error::Authentication)?;
        if static_cipher.len() != 48 {
            return Err(Error::Authentication);
        }
        dh(&mut self.noise, &self.local_private, y)?;
        let chain = Zeroizing::new(self.noise.chaining_key());
        let padding = padding_block(self.padding)?;
        let capacity = BLOCK_BUDGET
            .checked_sub(padding.len())
            .ok_or(Error::Length)?;
        let ri = blocks::router_info(&self.local_record, capacity).map_err(|_| Error::Length)?;
        let mut plain_conf = ri;
        plain_conf.extend_from_slice(&padding);
        if plain_conf.len() > BLOCK_BUDGET {
            return Err(Error::Length);
        }
        let payload_cipher = self
            .noise
            .encrypt_and_hash(&plain_conf)
            .map_err(|_| Error::Authentication)?;
        let mut masked = header;
        mask_header(&mut masked, &self.remote_intro, &kh2c, &payload_cipher);
        let mut out = Vec::with_capacity(16 + 48 + payload_cipher.len());
        out.extend_from_slice(&masked);
        out.extend_from_slice(&static_cipher);
        out.extend_from_slice(&payload_cipher);
        let established = Established {
            role: Role::Initiator,
            local: Endpoint {
                intro: self.local_intro,
                connection: self.local_connection,
            },
            remote: Endpoint {
                intro: self.remote_intro,
                connection: self.remote_connection,
            },
            chain,
            remote_id: self.remote_id,
            remote_datetime,
        };
        Ok(InitiatorReply::Confirmed {
            packet: out,
            established,
        })
    }
}

/// Configuration for validating and answering an incoming SSU2 request.
pub struct ResponderOptions {
    /// Correct token bytes for this peer; zero is rejected.
    pub token: [u8; 8],
    /// Optional observed peer socket address included as an Address block in
    /// the responder's authenticated reply (and Retry packet).
    pub address: Option<SocketAddr>,
    /// Optional relay tag included as a RelayTag block in the reply.
    pub relay_tag: Option<u32>,
    /// Optional replacement token `(expiry_seconds, token_bytes)` included as a
    /// NewToken block for future requests.
    pub new_token: Option<(u32, [u8; 8])>,
    /// Padding bytes added to the reply packet (bounded by the packet budget).
    pub padding: usize,
    /// Apply reserved/public endpoint checks (false permits private/loopback
    /// endpoints for controlled local networks).
    pub check_reserved: bool,
    /// Maximum supported SSU2 protocol version: 2 standard, 3 ML-KEM-512 or
    /// 4 ML-KEM-768. Incoming requests at or below this version are accepted.
    pub version: u8,
}
impl ResponderOptions {
    /// Create options for the supplied non-zero token with default version 2,
    /// zero padding and strict reserved-address checks.
    pub fn new(token: [u8; 8]) -> Self {
        Self {
            token,
            address: None,
            relay_tag: None,
            new_token: None,
            padding: 0,
            check_reserved: true,
            version: VERSION,
        }
    }

    /// Set the maximum supported version (2 standard, 3 ML-KEM-512, 4 ML-KEM-768).
    pub fn with_version(mut self, version: u8) -> Result<Self, Error> {
        let _ = mlkem_variant_for_version(version)?;
        self.version = version;
        Ok(self)
    }
}

/// Outcome of [`Responder::accept`] for an incoming `SessionRequest`.
pub enum ResponderReply {
    /// The token was stale/wrong; send this `Retry` datagram and keep no
    /// handshake state.
    Retry(Vec<u8>),
    /// The request was authentic; send the `SessionCreated` bytes and keep the
    /// responder state until `SessionConfirmed` arrives.
    Created(Box<Responder>, Vec<u8>),
}

/// Responder-side SSU2 handshake state after building `SessionCreated`.
///
/// Call [`Self::finish`] with the initiator's `SessionConfirmed` datagram to
/// validate its signed RouterInfo and obtain [`Established`] data-phase keys.
pub struct Responder {
    local_static_public: [u8; 32],
    local_intro: [u8; 32],
    local_connection: [u8; 8],
    remote_connection: [u8; 8],
    network: u8,
    version: u8,
    noise: SymmetricState,
    ephemeral: X25519Private,
    check_reserved: bool,
}

impl Responder {
    /// Return the SSU2 handshake version negotiated for this attempt.
    pub fn version(&self) -> u8 {
        self.version
    }
    /// Validate a SessionRequest. A wrong token returns a Retry packet and no
    /// session state, mirroring the reference's token-mismatch path.
    pub fn accept(
        local_private: &X25519Private,
        local_record: &[u8],
        request: &[u8],
        network: u8,
        now: Timestamp,
        options: &ResponderOptions,
    ) -> Result<ResponderReply, Error> {
        if options.token == [0; 8] {
            return Err(Error::Token);
        }
        if request.len() < 90 || request.len() > MAX_PACKET {
            return Err(Error::Length);
        }
        let local_public = *local_private.public_key().as_bytes();
        let local = descriptor(
            local_record,
            network,
            now,
            Some(local_public),
            RI_AGE,
            options.check_reserved,
        )?;
        let raw: [u8; 16] = request[..16].try_into().expect("checked header");
        let header = unmask_both(&raw, &local.intro_key, &request[16..]);
        if header[12] != REQUEST {
            return Err(Error::Header);
        }
        let requested_version = header[13];
        let version = if requested_version == VERSION {
            VERSION
        } else if (3..=4).contains(&requested_version) && requested_version <= options.version {
            requested_version
        } else {
            return Err(Error::Unsupported);
        };
        if options.version < VERSION || options.version > 4 {
            return Err(Error::Unsupported);
        }
        if header[14] != network {
            return Err(Error::Identity);
        }
        let local_connection: [u8; 8] = header[..8].try_into().expect("connection id");
        let mut header_x: [u8; 48] = request[16..64].try_into().expect("checked header");
        xor_header_x(&mut header_x, &local.intro_key);
        let remote_connection: [u8; 8] = header_x[..8].try_into().expect("connection id");
        let token: [u8; 8] = header_x[8..16].try_into().expect("token");
        if token != options.token {
            let retry = retry_packet(
                &local.intro_key,
                network,
                version,
                local_connection,
                remote_connection,
                options.address,
                options.token,
                now,
                options.padding,
            )?;
            return Ok(ResponderReply::Retry(retry));
        }
        let x: [u8; 32] = header_x[16..48].try_into().expect("ephemeral key");
        let mut noise = init_noise(version, &local.static_key)?;
        if version > 2 {
            noise.mix_hash(local.id.as_bytes());
        }
        mix_header_pair(&mut noise, &header, &header_x[..16]);
        noise.mix_hash(&x);
        dh(&mut noise, local_private, x)?;
        let mut offset = 64usize;
        let pq_remote = if let Some(variant) = mlkem_variant_for_version(version)? {
            let key_len = variant.public_key_len();
            let end = offset.checked_add(key_len + 16).ok_or(Error::Length)?;
            if end > request.len() {
                return Err(Error::Length);
            }
            let frame = noise
                .decrypt_and_hash(&request[offset..end])
                .map_err(|_| Error::Authentication)?;
            let public =
                MlKemPublicKey::from_bytes(variant, &frame).map_err(|_| Error::Authentication)?;
            offset = end;
            Some(public)
        } else {
            None
        };
        let plain = noise
            .decrypt_and_hash(&request[offset..])
            .map_err(|_| Error::Authentication)?;
        let _ = check_blocks(&plain, now)?;

        let ephemeral = X25519Private::generate().map_err(|_| Error::Entropy)?;
        let y = *ephemeral.public_key().as_bytes();
        let kh2 = derive_header_key(&noise.chaining_key(), b"SessCreateHeader");
        let number: [u8; 4] = random_array().map_err(|_| Error::Entropy)?;
        let header = packet_header(remote_connection, number, CREATED, [version, network, 0]);
        let mut header_x = [0u8; 48];
        header_x[..8].copy_from_slice(&local_connection);
        header_x[16..].copy_from_slice(&y);
        mix_header_pair(&mut noise, &header, &header_x[..16]);
        noise.mix_hash(&y);
        dh(&mut noise, &ephemeral, x)?;
        let mut pq_cipher = Vec::new();
        if let Some(public) = pq_remote {
            let (ciphertext, shared) = public.encapsulate().map_err(|_| Error::Entropy)?;
            let frame = noise
                .encrypt_and_hash(&ciphertext)
                .map_err(|_| Error::Authentication)?;
            noise.mix_key(&shared);
            pq_cipher.extend_from_slice(&frame);
        }
        let mut plain = datetime_block(now)?;
        if let Some(address) = options.address {
            plain.extend_from_slice(&blocks::address(address));
        }
        if let Some(tag) = options.relay_tag {
            plain.extend_from_slice(&blocks::relay_tag(tag));
        }
        if let Some((expires, token)) = options.new_token {
            plain.extend_from_slice(&blocks::new_token(expires, token));
        }
        plain.extend_from_slice(&padding_block(options.padding)?);
        if plain.len() > BLOCK_BUDGET {
            return Err(Error::Length);
        }
        let block_cipher = noise
            .encrypt_and_hash(&plain)
            .map_err(|_| Error::Authentication)?;
        pq_cipher.extend_from_slice(&block_cipher);
        let ciphertext = pq_cipher;
        let mut masked = header;
        mask_header(&mut masked, &local.intro_key, &kh2, &ciphertext);
        xor_header_x(&mut header_x, &kh2);
        let mut out = Vec::with_capacity(16 + 48 + ciphertext.len());
        out.extend_from_slice(&masked);
        out.extend_from_slice(&header_x);
        out.extend_from_slice(&ciphertext);
        Ok(ResponderReply::Created(
            Box::new(Self {
                local_static_public: local_public,
                local_intro: local.intro_key,
                local_connection,
                remote_connection,
                network,
                version,
                noise,
                ephemeral,
                check_reserved: options.check_reserved,
            }),
            out,
        ))
    }

    /// Authenticate SessionConfirmed, verifying the embedded signed RouterInfo
    /// (90-minute maximum age, 120-second future skew) and binding its SSU2
    /// static key to the decrypted part 1 key. Only single-fragment messages
    /// are accepted in this implementation.
    pub fn finish(self, confirmed: &[u8], now: Timestamp) -> Result<Established, Error> {
        if confirmed.len() < 83 || confirmed.len() > MAX_PACKET {
            return Err(Error::Length);
        }
        let raw: [u8; 16] = confirmed[..16].try_into().expect("checked header");
        let kh2 = derive_header_key(&self.noise.chaining_key(), b"SessionConfirmed");
        let header = unmask_split(&raw, &self.local_intro, &kh2, &confirmed[16..]);
        if header[12] != CONFIRMED {
            return Err(Error::Header);
        }
        if header[8..12] != [0; 4] {
            return Err(Error::Header);
        }
        if header[13..] != [1, 0, 0] {
            return Err(Error::Unsupported);
        }
        if header[..8] != self.local_connection {
            return Err(Error::Header);
        }
        let mut noise = self.noise;
        noise.mix_hash(&header);
        let static_plain = noise
            .decrypt_and_hash(&confirmed[16..64])
            .map_err(|_| Error::Authentication)?;
        let s: [u8; 32] = static_plain.try_into().map_err(|_| Error::Length)?;
        if s == self.local_static_public {
            return Err(Error::Identity);
        }
        dh(&mut noise, &self.ephemeral, s)?;
        let chain = Zeroizing::new(noise.chaining_key());
        let plain = noise
            .decrypt_and_hash(&confirmed[64..])
            .map_err(|_| Error::Authentication)?;
        let decoded = check_blocks(&plain, now)?;
        if decoded.first().map(Block::kind) != Some(blocks::ROUTER_INFO) {
            return Err(Error::Block);
        }
        let remote_datetime = decoded.iter().find_map(|block| match block {
            Block::DateTime(seconds) => Some(*seconds),
            _ => None,
        });
        let info = match decoded.into_iter().next() {
            Some(Block::RouterInfo(info)) => info,
            _ => return Err(Error::Block),
        };
        let remote = descriptor(
            &info.record,
            self.network,
            now,
            Some(s),
            CONFIRMED_RI_AGE,
            self.check_reserved,
        )?;
        let established = Established {
            role: Role::Responder,
            local: Endpoint {
                intro: self.local_intro,
                connection: self.local_connection,
            },
            remote: Endpoint {
                intro: remote.intro_key,
                connection: self.remote_connection,
            },
            chain,
            remote_id: remote.id,
            remote_datetime,
        };
        Ok(established)
    }
}

#[allow(clippy::too_many_arguments)]
fn retry_packet(
    intro_key: &[u8; 32],
    network: u8,
    version: u8,
    local_connection: [u8; 8],
    remote_connection: [u8; 8],
    address: Option<SocketAddr>,
    token: [u8; 8],
    now: Timestamp,
    padding: usize,
) -> Result<Vec<u8>, Error> {
    let number: [u8; 4] = random_array().map_err(|_| Error::Entropy)?;
    let header = packet_header(remote_connection, number, RETRY, [version, network, 0]);
    let mut header_x = [0u8; 16];
    header_x[..8].copy_from_slice(&local_connection);
    header_x[8..].copy_from_slice(&token);
    let mut plain = datetime_block(now)?;
    if let Some(address) = address {
        plain.extend_from_slice(&blocks::address(address));
    }
    plain.extend_from_slice(&padding_block(padding)?);
    if plain.len() > BLOCK_BUDGET {
        return Err(Error::Length);
    }
    let mut aad = [0u8; 32];
    aad[..16].copy_from_slice(&header);
    aad[16..].copy_from_slice(&header_x);
    let packet_number = u32::from_be_bytes(number);
    let ciphertext = aead_encrypt(intro_key, &noise_nonce(packet_number.into()), &aad, &plain)
        .map_err(|_| Error::Authentication)?;
    let mut masked = header;
    mask_header(&mut masked, intro_key, intro_key, &ciphertext);
    let mut masked_x = header_x;
    xor_header_x(&mut masked_x, intro_key);
    let mut out = Vec::with_capacity(16 + 16 + ciphertext.len());
    out.extend_from_slice(&masked);
    out.extend_from_slice(&masked_x);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}
