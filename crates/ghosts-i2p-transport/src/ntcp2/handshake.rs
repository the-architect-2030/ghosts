//! Whole-message NTCP2 XK handshake (standard version 2 and ML-KEM hybrid
//! versions 3/4/5), with whole-message padding and no socket parsing.
//!
//! # Overview
//!
//! In NTCP2 the initiator sends `SessionRequest`, the responder replies with
//! `SessionCreated`, and the initiator finishes with `SessionConfirmed`. Each
//! message is processed whole: this module validates signed `RouterInfo`
//! bindings, runs the Noise XK transcript (with an ML-KEM encapsulation frame
//! in versions 3/4/5), applies the configured padding and derives the data
//! phase [`Session`]. Socket framing and buffering live in the caller; bounded
//! length helpers let a nonblocking adapter decide how many bytes to wait for.
//!
//! Version 2 uses X25519 only; version 3 adds ML-KEM-512, version 4 ML-KEM-768
//! and version 5 ML-KEM-1024. New sessions default to version 2 for
//! compatibility unless a caller/config selects a hybrid version.
use super::{Error, Session};
use ghosts_i2p_core::{
    time::{Deadline, Monotonic, Timestamp},
    wire::RouterHash,
};
use ghosts_i2p_crypto::{
    ml_kem::{MlKemPrivateKey, MlKemPublicKey, MlKemVariant},
    modern::{
        rng::fill_random,
        x25519::{X25519Private, X25519Public},
    },
    noise::{SymmetricState, init_noise_xk_ntcp2, init_noise_xk_ntcp2_mlkem},
    symmetric::{
        aes::{aes256_cbc_decrypt, aes256_cbc_encrypt},
        hash::sha256,
    },
};
use ghosts_i2p_protocol::router_info::{RouterInfo, Transport, TransportKeys};
use std::{collections::BTreeMap, time::Duration};

/// Default NTCP2 handshake version used when no explicit version is selected
/// (standard X25519 without ML-KEM).
pub const VERSION: u8 = 2;
const MAX_HANDSHAKE: usize = 944;
const MAX_PQ_EXTRA: usize = 1584;
const MAX_CONFIRMED: usize = 3072 + 4 + 16;
const DEADLINE: Duration = Duration::from_secs(10);

/// NTCP2 version to ML-KEM mapping: 2 standard X25519, 3 ML-KEM-512,
/// 4 ML-KEM-768, 5 ML-KEM-1024.
pub fn mlkem_variant_for_version(version: u8) -> Result<Option<MlKemVariant>, Error> {
    match version {
        2 => Ok(None),
        3 => Ok(Some(MlKemVariant::MlKem512)),
        4 => Ok(Some(MlKemVariant::MlKem768)),
        5 => Ok(Some(MlKemVariant::MlKem1024)),
        _ => Err(Error::Unsupported),
    }
}

fn init_noise(version: u8, static_key: &[u8; 32]) -> Result<SymmetricState, Error> {
    match mlkem_variant_for_version(version)? {
        Some(variant) => Ok(init_noise_xk_ntcp2_mlkem(variant, static_key)),
        None => Ok(init_noise_xk_ntcp2(static_key)),
    }
}

/// Shared by inbound attempts at a single router. Never evict unexpired
/// handshakes to accommodate new entries.
pub struct ReplayCache {
    clock: Monotonic,
    capacity: usize,
    seen: BTreeMap<[u8; 32], Deadline>,
}
impl ReplayCache {
    /// Create a replay cache holding at most `capacity` unexpired ephemeral
    /// hashes (`1..=4096`).
    ///
    /// The cache is shared by incoming handshake attempts at one router; it
    /// never evicts unexpired entries, so a full cache rejects new attempts
    /// rather than forgetting a seen ephemeral key.
    pub fn new(capacity: usize) -> Result<Self, Error> {
        if !(1..=4096).contains(&capacity) {
            return Err(Error::Capacity);
        }
        Ok(Self {
            clock: Monotonic::from_micros(0),
            capacity,
            seen: BTreeMap::new(),
        })
    }
    fn insert(&mut self, ephemeral: &[u8; 32], now: Monotonic) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::Time);
        }
        self.clock = now;
        let hash = sha256(ephemeral);
        self.seen.retain(|_, end| !end.expired(now));
        if self.seen.contains_key(&hash) {
            return Err(Error::Replay);
        }
        if self.seen.len() >= self.capacity {
            return Err(Error::Capacity);
        }
        self.seen.insert(
            hash,
            Deadline::after(now, Duration::from_secs(122)).map_err(|_| Error::Time)?,
        );
        Ok(())
    }
}

/// Wall and monotonic clock sample supplied to each handshake transition.
///
/// All samples for a handshake must come from the same clock domains so the
/// module can enforce timestamp freshness and the bounded handshake deadline.
#[derive(Clone, Copy)]
pub struct Time {
    /// Wall-clock timestamp used for RouterInfo/timestamp freshness checks.
    pub wall: Timestamp,
    /// Monotonic time used to enforce the handshake deadline.
    pub mono: Monotonic,
}
impl Time {
    fn check(self, later: Self) -> Result<(), Error> {
        if later
            .mono
            .elapsed_since(self.mono)
            .map_err(|_| Error::Time)?
            >= DEADLINE
        {
            return Err(Error::Time);
        }
        Ok(())
    }
}

struct Remote {
    id: RouterHash,
    public: [u8; 32],
    iv: Option<[u8; 16]>,
}
fn descriptor(
    raw: &[u8],
    network: u8,
    now: Timestamp,
    expected: Option<&[u8; 32]>,
    check_reserved: bool,
) -> Result<Remote, Error> {
    let info = RouterInfo::parse(raw).map_err(|_| Error::Identity)?;
    info.verify_envelope(
        network,
        now,
        Duration::from_secs(27 * 3600),
        Duration::from_secs(120),
    )
    .map_err(|_| Error::Identity)?;
    let id = RouterHash::from_bytes(*info.identity().ident_hash().as_bytes());
    for address in info.addresses() {
        if address.transport != Transport::Ntcp2 {
            continue;
        }
        let checked = address
            .check_with_reserved_policy(now, check_reserved)
            .map_err(|_| Error::Identity)?;
        if expected.is_some_and(|key| *key != checked.static_key) {
            continue;
        }
        let TransportKeys::Ntcp2 { iv } = checked.keys else {
            continue;
        };
        if expected.is_none() && iv.is_none() {
            continue;
        }
        return Ok(Remote {
            id,
            public: checked.static_key,
            iv,
        });
    }
    Err(Error::Identity)
}

fn dh(state: &mut SymmetricState, private: &X25519Private, public: [u8; 32]) -> Result<(), Error> {
    if public[31] & 0x80 != 0 {
        return Err(Error::Unsupported);
    }
    let secret = private
        .diffie_hellman(&X25519Public::from_bytes(public))
        .ok_or(Error::Agreement)?;
    state.mix_key(secret.as_bytes());
    Ok(())
}

fn options(now: Timestamp, padding: usize) -> Result<[u8; 16], Error> {
    if padding > MAX_HANDSHAKE - 64 {
        return Err(Error::Length);
    }
    let timestamp =
        u32::try_from(now.millis().saturating_add(500) / 1000).map_err(|_| Error::Time)?;
    let mut out = [0; 16];
    out[2..4].copy_from_slice(&(padding as u16).to_be_bytes());
    out[8..12].copy_from_slice(&timestamp.to_be_bytes());
    Ok(out)
}
fn hello(
    state: &mut SymmetricState,
    peer: RouterHash,
    iv: &[u8; 16],
    mut public: [u8; 32],
    opts: [u8; 16],
    pq_frame: Option<&[u8]>,
    mark_pq: bool,
) -> Result<Vec<u8>, Error> {
    if mark_pq {
        // NTCP2 signals the hybrid handshake by marking the encrypted ephemeral.
        public[31] |= 0x80;
    }
    aes256_cbc_encrypt(peer.as_bytes(), iv, &mut public).map_err(|_| Error::Length)?;
    let len = usize::from(u16::from_be_bytes([opts[2], opts[3]]));
    let frame_len = pq_frame.map_or(0, <[u8]>::len);
    let mut bytes = Vec::with_capacity(64 + frame_len + len);
    bytes.extend_from_slice(&public);
    if let Some(frame) = pq_frame {
        bytes.extend_from_slice(frame);
    }
    bytes.extend_from_slice(
        &state
            .encrypt_and_hash(&opts)
            .map_err(|_| Error::Authentication)?,
    );
    if len != 0 {
        let pad_start = 64 + frame_len;
        bytes.resize(pad_start + len, 0);
        fill_random(&mut bytes[pad_start..]).map_err(|_| Error::Entropy)?;
        state.mix_hash(&bytes[pad_start..]);
    }
    Ok(bytes)
}
fn unmask(bytes: &[u8], id: RouterHash, iv: &[u8; 16]) -> Result<[u8; 32], Error> {
    if !(64..=MAX_HANDSHAKE + MAX_PQ_EXTRA).contains(&bytes.len()) {
        return Err(Error::Length);
    }
    let mut key: [u8; 32] = bytes[..32].try_into().expect("checked fixed prefix");
    aes256_cbc_decrypt(id.as_bytes(), iv, &mut key).map_err(|_| Error::Length)?;
    Ok(key)
}
fn read_options_at(
    state: &mut SymmetricState,
    bytes: &[u8],
    offset: usize,
    now: Timestamp,
) -> Result<[u8; 16], Error> {
    let end = offset.checked_add(32).ok_or(Error::Length)?;
    if end > bytes.len() {
        return Err(Error::Length);
    }
    let opts: [u8; 16] = state
        .decrypt_and_hash(&bytes[offset..end])
        .map_err(|_| Error::Authentication)?
        .try_into()
        .map_err(|_| Error::Length)?;
    if usize::from(u16::from_be_bytes([opts[2], opts[3]])) != bytes.len() - end {
        return Err(Error::Length);
    }
    let secs = u32::from_be_bytes(opts[8..12].try_into().expect("timestamp"));
    if now.seconds().abs_diff(secs.into()) > 60 {
        return Err(Error::Time);
    }
    if bytes.len() > end {
        state.mix_hash(&bytes[end..]);
    }
    Ok(opts)
}

/// Initiator-side NTCP2 handshake state after `SessionRequest` has been built.
///
/// Call [`Self::confirm`] with the responder's `SessionCreated` to authenticate
/// it, produce `SessionConfirmed` and derive the data-phase [`Session`].
pub struct Initiator {
    start: Time,
    noise: SymmetricState,
    ephemeral: X25519Private,
    local: X25519Private,
    peer: RouterHash,
    iv: [u8; 16],
    record: Vec<u8>,
    remote_record: Vec<u8>,
    version: u8,
    pq_private: Option<Box<MlKemPrivateKey>>,
}
impl Initiator {
    /// Verify the signed static-key bindings before sending anything. Use a
    /// fresh ephemeral for each attempt. Caller pins the remote descriptor.
    /// The local key and record are copied so the initiator can be stored by a
    /// nonblocking socket adapter without borrowing router state.
    pub fn start(
        local: &X25519Private,
        record: &[u8],
        remote: &[u8],
        network: u8,
        time: Time,
        padding: usize,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::start_inner(local, record, remote, network, time, padding, VERSION, true)
    }

    /// Start with an explicit NTCP2 protocol version (2 standard, 3/4/5 PQ).
    pub fn start_with_version(
        local: &X25519Private,
        record: &[u8],
        remote: &[u8],
        network: u8,
        time: Time,
        padding: usize,
        version: u8,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::start_inner(local, record, remote, network, time, padding, version, true)
    }

    /// Like [`Self::start`], with control over reserved-address checks.
    ///
    /// `check_reserved = true` rejects loopback/private advertised endpoints;
    /// `false` permits them for controlled local tests while still rejecting
    /// unspecified/broadcast/multicast addresses.
    pub fn start_with_reserved_policy(
        local: &X25519Private,
        record: &[u8],
        remote: &[u8],
        network: u8,
        time: Time,
        padding: usize,
        check_reserved: bool,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::start_inner(
            local,
            record,
            remote,
            network,
            time,
            padding,
            VERSION,
            check_reserved,
        )
    }

    /// Start a handshake with both an explicit protocol version and
    /// reserved-address policy.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_reserved_policy_and_version(
        local: &X25519Private,
        record: &[u8],
        remote: &[u8],
        network: u8,
        time: Time,
        padding: usize,
        version: u8,
        check_reserved: bool,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::start_inner(
            local,
            record,
            remote,
            network,
            time,
            padding,
            version,
            check_reserved,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_inner(
        local: &X25519Private,
        record: &[u8],
        remote: &[u8],
        network: u8,
        time: Time,
        padding: usize,
        version: u8,
        check_reserved: bool,
    ) -> Result<(Self, Vec<u8>), Error> {
        if network == 0 {
            return Err(Error::Network);
        }
        let mut opts = options(time.wall, padding)?;
        let mine = descriptor(
            record,
            network,
            time.wall,
            Some(local.public_key().as_bytes()),
            check_reserved,
        )?;
        let other = descriptor(remote, network, time.wall, None, check_reserved)?;
        if mine.id == other.id || mine.public == other.public {
            return Err(Error::Identity);
        }
        let ephemeral = X25519Private::generate().map_err(|_| Error::Entropy)?;
        let x = *ephemeral.public_key().as_bytes();
        let mut noise = init_noise(version, &other.public)?;
        noise.mix_hash(&x);
        dh(&mut noise, &ephemeral, other.public)?;
        opts[0] = network;
        opts[1] = 2;
        opts[4..6].copy_from_slice(&((record.len() + 20) as u16).to_be_bytes());
        let mut pq_cipher = None;
        let mut pq_private = None;
        if let Some(variant) = mlkem_variant_for_version(version)? {
            let private = MlKemPrivateKey::generate(variant).map_err(|_| Error::Entropy)?;
            let public = private.public_key().as_bytes().to_vec();
            let frame = noise
                .encrypt_and_hash(&public)
                .map_err(|_| Error::Authentication)?;
            pq_cipher = Some(frame);
            pq_private = Some(Box::new(private));
        }
        let request = hello(
            &mut noise,
            other.id,
            &other.iv.ok_or(Error::Identity)?,
            x,
            opts,
            pq_cipher.as_deref(),
            pq_cipher.is_some(),
        )?;
        let iv = request[16..32].try_into().expect("CBC tail");
        let local = X25519Private::from_bytes(&local.to_bytes());
        Ok((
            Self {
                start: time,
                noise,
                ephemeral,
                local,
                peer: other.id,
                iv,
                record: record.to_vec(),
                remote_record: remote.to_vec(),
                version,
                pq_private,
            },
            request,
        ))
    }

    /// Return the NTCP2 handshake version selected for this attempt.
    pub fn version(&self) -> u8 {
        self.version
    }
    /// Determine the complete SessionCreated length from a buffered prefix.
    /// Returns `None` until enough header/frame/options bytes have arrived.
    pub fn expected_created_len(&self, prefix: &[u8], time: Time) -> Result<Option<usize>, Error> {
        if prefix.len() < 64 {
            return Ok(None);
        }
        let y = unmask(&prefix[..64], self.peer, &self.iv)?;
        let mut noise = self.noise.clone();
        noise.mix_hash(&y);
        dh(&mut noise, &self.ephemeral, y)?;
        let mut offset = 32usize;
        if let Some(variant) = mlkem_variant_for_version(self.version)? {
            let frame_len = variant.ciphertext_len() + 16;
            let frame_end = offset + frame_len;
            let opts_end = frame_end + 32;
            if prefix.len() < opts_end {
                return Ok(None);
            }
            let ciphertext = noise
                .decrypt_and_hash(&prefix[offset..frame_end])
                .map_err(|_| Error::Authentication)?;
            let private = self.pq_private.as_deref().ok_or(Error::Authentication)?;
            let shared = private
                .decapsulate(&ciphertext)
                .map_err(|_| Error::Authentication)?;
            noise.mix_key(&shared);
            offset = frame_end;
        }
        let opts: [u8; 16] = noise
            .decrypt_and_hash(&prefix[offset..offset + 32])
            .map_err(|_| Error::Authentication)?
            .try_into()
            .map_err(|_| Error::Length)?;
        let secs = u32::from_be_bytes(opts[8..12].try_into().expect("timestamp"));
        if time.wall.seconds().abs_diff(secs.into()) > 60 {
            return Err(Error::Time);
        }
        let padding = usize::from(u16::from_be_bytes([opts[2], opts[3]]));
        if padding > MAX_HANDSHAKE - 64 {
            return Err(Error::Length);
        }
        if let Some(variant) = mlkem_variant_for_version(self.version)? {
            return Ok(Some(64 + variant.ciphertext_len() + 16 + padding));
        }
        Ok(Some(64 + padding))
    }
    /// The returned confirmation must precede every data-phase frame.
    pub fn confirm(mut self, created: &[u8], time: Time) -> Result<(Vec<u8>, Session), Error> {
        self.start.check(time)?;
        let y = unmask(created, self.peer, &self.iv)?;
        self.noise.mix_hash(&y);
        dh(&mut self.noise, &self.ephemeral, y)?;
        let mut offset = 32usize;
        if let Some(variant) = mlkem_variant_for_version(self.version)? {
            let frame_len = variant.ciphertext_len() + 16;
            let end = offset + frame_len;
            if end > created.len() {
                return Err(Error::Length);
            }
            let ciphertext = self
                .noise
                .decrypt_and_hash(&created[offset..end])
                .map_err(|_| Error::Authentication)?;
            let private = self.pq_private.as_deref().ok_or(Error::Authentication)?;
            let shared = private
                .decapsulate(&ciphertext)
                .map_err(|_| Error::Authentication)?;
            self.noise.mix_key(&shared);
            offset = end;
        }
        read_options_at(&mut self.noise, created, offset, time.wall)?;
        let mut confirmation = self
            .noise
            .encrypt_and_hash(self.local.public_key().as_bytes())
            .map_err(|_| Error::Authentication)?;
        dh(&mut self.noise, &self.local, y)?;
        let mut block = Vec::with_capacity(4 + self.record.len());
        block.push(2);
        block.extend_from_slice(&((self.record.len() + 1) as u16).to_be_bytes());
        block.push(0);
        block.extend_from_slice(&self.record);
        confirmation.extend_from_slice(
            &self
                .noise
                .encrypt_and_hash(&block)
                .map_err(|_| Error::Authentication)?,
        );
        Ok((
            confirmation,
            Session::derive(self.noise, self.peer, true, self.remote_record),
        ))
    }
}

/// Responder-side NTCP2 handshake state after accepting `SessionRequest`.
///
/// Call [`Self::finish`] with the initiator's `SessionConfirmed` to authenticate
/// its RouterInfo and derive the data-phase [`Session`].
pub struct Responder {
    start: Time,
    noise: SymmetricState,
    ephemeral: X25519Private,
    expected: usize,
    network: u8,
    version: u8,
    local: Remote,
    check_reserved: bool,
}
impl Responder {
    /// Return the NTCP2 handshake version selected for this response.
    pub fn version(&self) -> u8 {
        self.version
    }
    /// Validate a `SessionRequest` and build the responder's `SessionCreated`.
    ///
    /// The returned [`Self`] carries handshake state and the `Vec<u8>` is the
    /// reply to send. Uses the standard version 2 and reserved-address checks.
    /// `replays` records the initiator ephemeral and rejects duplicates.
    pub fn accept(
        local: &X25519Private,
        record: &[u8],
        request: &[u8],
        network: u8,
        time: Time,
        padding: usize,
        replays: &mut ReplayCache,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::accept_with_reserved_policy_and_version(
            local, record, request, network, time, padding, replays, VERSION, true,
        )
    }

    /// Like [`Self::accept`] with an explicit reserved-address policy.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_with_reserved_policy(
        local: &X25519Private,
        record: &[u8],
        request: &[u8],
        network: u8,
        time: Time,
        padding: usize,
        replays: &mut ReplayCache,
        check_reserved: bool,
    ) -> Result<(Self, Vec<u8>), Error> {
        Self::accept_with_reserved_policy_and_version(
            local,
            record,
            request,
            network,
            time,
            padding,
            replays,
            VERSION,
            check_reserved,
        )
    }

    /// Like [`Self::accept`] with both explicit version and reserved-address
    /// policy. Incoming requests may negotiate at or below
    /// `configured_version`.
    #[allow(clippy::too_many_arguments)]
    pub fn accept_with_reserved_policy_and_version(
        local: &X25519Private,
        record: &[u8],
        request: &[u8],
        network: u8,
        time: Time,
        padding: usize,
        replays: &mut ReplayCache,
        configured_version: u8,
        check_reserved: bool,
    ) -> Result<(Self, Vec<u8>), Error> {
        if network == 0 {
            return Err(Error::Network);
        }
        let _ = mlkem_variant_for_version(configured_version)?;
        let response = options(time.wall, padding)?;
        let mine = descriptor(
            record,
            network,
            time.wall,
            Some(local.public_key().as_bytes()),
            check_reserved,
        )?;
        let mut x = unmask(request, mine.id, &mine.iv.ok_or(Error::Identity)?)?;
        let pq_requested = x[31] & 0x80 != 0;
        let version = if pq_requested {
            x[31] &= 0x7f;
            if configured_version == VERSION {
                return Err(Error::Unsupported);
            }
            configured_version
        } else {
            VERSION
        };
        let mut noise = init_noise(version, &mine.public)?;
        noise.mix_hash(&x);
        dh(&mut noise, local, x)?;
        let mut offset = 32usize;
        let mut pq_remote = None;
        if let Some(variant) = mlkem_variant_for_version(version)? {
            let key_len = variant.public_key_len();
            let end = offset + key_len + 16;
            if end > request.len() {
                return Err(Error::Length);
            }
            let frame = noise
                .decrypt_and_hash(&request[offset..end])
                .map_err(|_| Error::Authentication)?;
            let public =
                MlKemPublicKey::from_bytes(variant, &frame).map_err(|_| Error::Authentication)?;
            pq_remote = Some(public);
            offset = end;
        }
        let opts = read_options_at(&mut noise, request, offset, time.wall)?;
        if opts[0] != network || opts[1] != 2 {
            return Err(Error::Network);
        }
        let expected = usize::from(u16::from_be_bytes([opts[4], opts[5]]));
        if !(19..=MAX_CONFIRMED).contains(&expected) {
            return Err(Error::Length);
        }
        replays.insert(&x, time.mono)?;
        let ephemeral = X25519Private::generate().map_err(|_| Error::Entropy)?;
        let y = *ephemeral.public_key().as_bytes();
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
        let iv = request[16..32].try_into().expect("CBC tail");
        let created = hello(
            &mut noise,
            mine.id,
            &iv,
            y,
            response,
            if pq_cipher.is_empty() {
                None
            } else {
                Some(&pq_cipher)
            },
            false,
        )?;
        Ok((
            Self {
                start: time,
                noise,
                ephemeral,
                expected,
                network,
                version,
                local: mine,
                check_reserved,
            },
            created,
        ))
    }
    /// Exact length of the initiator SessionConfirmed message.
    pub fn confirmation_len(&self) -> usize {
        48 + self.expected
    }
    /// Authenticate `SessionConfirmed`, validate the initiator's RouterInfo and
    /// derive the responder-side data-phase [`Session`].
    ///
    /// Wrong lengths, expired handshakes, block/auth failures or a RouterInfo
    /// that matches the local identity are rejected.
    pub fn finish(mut self, confirmation: &[u8], time: Time) -> Result<Session, Error> {
        self.start.check(time)?;
        if confirmation.len() != 48 + self.expected {
            return Err(Error::Length);
        }
        let key = self
            .noise
            .decrypt_and_hash(&confirmation[..48])
            .map_err(|_| Error::Authentication)?
            .try_into()
            .map_err(|_| Error::Length)?;
        dh(&mut self.noise, &self.ephemeral, key)?;
        let block = self
            .noise
            .decrypt_and_hash(&confirmation[48..])
            .map_err(|_| Error::Authentication)?;
        if block.len() < 4
            || block[0] != 2
            || block[3] != 0
            || usize::from(u16::from_be_bytes([block[1], block[2]])) != block.len() - 3
        {
            return Err(Error::Block);
        }
        let peer = descriptor(
            &block[4..],
            self.network,
            time.wall,
            Some(&key),
            self.check_reserved,
        )?;
        if peer.id == self.local.id || peer.public == self.local.public {
            return Err(Error::Identity);
        }
        Ok(Session::derive(
            self.noise,
            peer.id,
            false,
            block[4..].to_vec(),
        ))
    }
}

/// Determine the complete NTCP2 SessionRequest length from a 64-byte prefix
/// without consuming replay state. Returns `None` until 64 bytes are buffered.
pub fn responder_request_len(
    local: &X25519Private,
    record: &[u8],
    prefix: &[u8],
    network: u8,
    time: Time,
) -> Result<Option<usize>, Error> {
    responder_request_len_with_reserved_policy(local, record, prefix, network, time, true)
}

/// Like [`responder_request_len`] with an explicit reserved-address policy.
pub fn responder_request_len_with_reserved_policy(
    local: &X25519Private,
    record: &[u8],
    prefix: &[u8],
    network: u8,
    time: Time,
    check_reserved: bool,
) -> Result<Option<usize>, Error> {
    responder_request_len_with_reserved_policy_and_version(
        local,
        record,
        prefix,
        network,
        time,
        VERSION,
        check_reserved,
    )
}

/// Buffered SessionRequest length helper supporting standard and configured
/// ML-KEM hybrid versions.
#[allow(clippy::too_many_arguments)]
pub fn responder_request_len_with_reserved_policy_and_version(
    local: &X25519Private,
    record: &[u8],
    prefix: &[u8],
    network: u8,
    time: Time,
    configured_version: u8,
    check_reserved: bool,
) -> Result<Option<usize>, Error> {
    if network == 0 {
        return Err(Error::Network);
    }
    let _ = mlkem_variant_for_version(configured_version)?;
    if prefix.len() < 64 {
        return Ok(None);
    }
    let mine = descriptor(
        record,
        network,
        time.wall,
        Some(local.public_key().as_bytes()),
        check_reserved,
    )?;
    let mut x = unmask(&prefix[..64], mine.id, &mine.iv.ok_or(Error::Identity)?)?;
    let pq_requested = x[31] & 0x80 != 0;
    let version = if pq_requested {
        x[31] &= 0x7f;
        if configured_version == VERSION {
            return Err(Error::Unsupported);
        }
        configured_version
    } else {
        VERSION
    };
    let mut noise = init_noise(version, &mine.public)?;
    noise.mix_hash(&x);
    dh(&mut noise, local, x)?;
    let mut offset = 32usize;
    if let Some(variant) = mlkem_variant_for_version(version)? {
        let key_len = variant.public_key_len();
        let frame_end = offset + key_len + 16;
        let opts_end = frame_end + 32;
        if prefix.len() < opts_end {
            return Ok(None);
        }
        // Verify the frame while deriving the options state.
        let _ = noise
            .decrypt_and_hash(&prefix[offset..frame_end])
            .map_err(|_| Error::Authentication)?;
        offset = frame_end;
    }
    let opts: [u8; 16] = noise
        .decrypt_and_hash(&prefix[offset..offset + 32])
        .map_err(|_| Error::Authentication)?
        .try_into()
        .map_err(|_| Error::Length)?;
    let secs = u32::from_be_bytes(opts[8..12].try_into().expect("timestamp"));
    if time.wall.seconds().abs_diff(secs.into()) > 60 {
        return Err(Error::Time);
    }
    let padding = usize::from(u16::from_be_bytes([opts[2], opts[3]]));
    if padding > MAX_HANDSHAKE - 64 {
        return Err(Error::Length);
    }
    if let Some(variant) = mlkem_variant_for_version(version)? {
        Ok(Some(64 + variant.public_key_len() + 16 + padding))
    } else {
        Ok(Some(64 + padding))
    }
}
