//! Short outbound build payloads. The caller supplies the verified route and
//! a unique reply ID. Garlic wrapping and transit admission are separate.
use crate::{
    Error,
    config::{Inbound, Outbound, Target},
    crypto::{Cell, Layer},
};
use ghosts_i2p_core::{
    time::{Monotonic, Timestamp},
    wire::{MessageId, RouterHash, TunnelId},
};
use ghosts_i2p_crypto::{
    modern::{
        rng::{fill_random, random_array},
        x25519::X25519Private,
    },
    noise::{SymmetricState, init_noise_n},
    symmetric::{
        chacha::{aead_decrypt, aead_encrypt, chacha20_xor_with_counter},
        kdf::hkdf_sha256,
        nonce::noise_nonce,
    },
};
use ghosts_i2p_protocol::i2np::{Kind, Message, TimeStatus, time_status};
use zeroize::Zeroizing;

const SIZE: usize = 218;
type Key = Zeroizing<[u8; 32]>;
struct State {
    index: usize,
    key: Key,
    hash: [u8; 32],
    layer: Layer,
    garlic: Option<(Key, [u8; 8])>,
}
fn expand(chain: &mut Key, label: &[u8]) -> Key {
    let mut bytes = Zeroizing::new([0; 64]);
    hkdf_sha256(&chain[..], &[], label, &mut bytes[..]).expect("fixed HKDF");
    chain.copy_from_slice(&bytes[..32]);
    Zeroizing::new(bytes[32..].try_into().expect("second half"))
}
struct Derived {
    reply_key: Key,
    hash: [u8; 32],
    layer_key: Key,
    layer_iv: Key,
    garlic: Option<(Key, [u8; 8])>,
}
fn derive_parts(noise: &SymmetricState, endpoint: bool) -> Result<Derived, Error> {
    let mut chain = Zeroizing::new(noise.chaining_key());
    let reply_key = expand(&mut chain, b"SMTunnelReplyKey");
    let layer_key = expand(&mut chain, b"SMTunnelLayerKey");
    if endpoint {
        let layer_iv = expand(&mut chain, b"TunnelLayerIVKey");
        let garlic_key = expand(&mut chain, b"RGarlicKeyAndTag");
        let mut garlic_tag = [0u8; 8];
        garlic_tag.copy_from_slice(&chain[..8]);
        Ok(Derived {
            reply_key,
            hash: noise.handshake_hash(),
            layer_key,
            layer_iv,
            garlic: Some((garlic_key, garlic_tag)),
        })
    } else {
        Ok(Derived {
            reply_key,
            hash: noise.handshake_hash(),
            layer_key,
            layer_iv: chain,
            garlic: None,
        })
    }
}

impl State {
    fn derive(noise: SymmetricState, index: usize, endpoint: bool) -> Result<Self, Error> {
        let parts = derive_parts(&noise, endpoint)?;
        Ok(Self {
            index,
            key: parts.reply_key,
            hash: parts.hash,
            layer: Layer::new(parts.layer_key, parts.layer_iv)?,
            garlic: parts.garlic,
        })
    }
    fn mask(&self, index: usize, record: &mut [u8]) {
        debug_assert_ne!(self.index, index);
        chacha20_xor_with_counter(&self.key, 1, &noise_nonce(index as u64), record);
    }
}
fn record(data: &mut [u8], index: usize) -> &mut [u8] {
    let offset = 1 + index * SIZE;
    &mut data[offset..offset + SIZE]
}
fn shuffle(count: usize) -> Result<Vec<usize>, Error> {
    let mut order: Vec<_> = (0..count).collect();
    let random = random_array::<64>().map_err(|_| Error::Entropy)?;
    let mut source = random.into_iter().map(usize::from);
    for n in (2..=count).rev() {
        let sampled = source.find(|v| *v < 256 - 256 % n).ok_or(Error::Entropy)?;
        order.swap(n - 1, sampled % n);
    }
    Ok(order)
}

pub struct Pending {
    states: Vec<State>,
    count: usize,
    reply: MessageId,
    started: Monotonic,
    first: Target,
}
pub struct Established {
    last: Monotonic,
    layers: Vec<Layer>,
    first: Target,
    started: Monotonic,
}

impl Pending {
    pub fn first(&self) -> Target {
        self.first
    }
    pub fn hops(&self) -> usize {
        self.states.len()
    }
    pub fn started(&self) -> Monotonic {
        self.started
    }
    /// One-time RGarlicKeyAndTag derived by the endpoint hop for an outbound
    /// build reply, as `(tag, key)` when the reply target is remote.
    pub fn reply_credential(&self) -> Option<([u8; 8], [u8; 32])> {
        self.states
            .iter()
            .rev()
            .find_map(|state| state.garlic.as_ref().map(|(key, tag)| (*tag, **key)))
    }
}
impl Established {
    pub fn first(&self) -> Target {
        self.first
    }
    pub fn hops(&self) -> usize {
        self.layers.len()
    }
    pub fn started(&self) -> Monotonic {
        self.started
    }
}
impl Outbound {
    pub fn request(
        self,
        reply: MessageId,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<(Pending, Vec<u8>), Error> {
        if reply.value() == 0 {
            return Err(Error::Reply);
        }
        let minutes = wall.minutes().map_err(|_| Error::Time)?;
        let count = if self.hops.len() <= 4 { 4 } else { 8 };
        let order = shuffle(count)?;
        let mut data = vec![0; 1 + count * SIZE];
        data[0] = count as u8;
        fill_random(&mut data[1..]).map_err(|_| Error::Entropy)?;
        let mut states = Vec::with_capacity(self.hops.len());
        for (i, hop) in self.hops.iter().enumerate() {
            let index = order[i];
            let next = self.hops.get(i + 1);
            let endpoint = next.is_none();
            let target = next.map_or(self.reply, |h| h.target);
            let mut clear = Zeroizing::new([0u8; 154]);
            clear[..4].copy_from_slice(&hop.target.tunnel.value().to_be_bytes());
            clear[4..8].copy_from_slice(&target.tunnel.value().to_be_bytes());
            clear[8..40].copy_from_slice(target.router.as_bytes());
            if endpoint {
                clear[40] = 0x40;
            }
            clear[44..48].copy_from_slice(&minutes.to_be_bytes());
            clear[48..52].copy_from_slice(&600u32.to_be_bytes());
            if endpoint {
                clear[52..56].copy_from_slice(&reply.value().to_be_bytes());
            } else {
                fill_random(&mut clear[52..56]).map_err(|_| Error::Entropy)?;
            }
            let ephemeral = X25519Private::generate().map_err(|_| Error::Entropy)?;
            let public = ephemeral.public_key();
            let dh = ephemeral.diffie_hellman(&hop.key).ok_or(Error::Key)?;
            let mut noise = init_noise_n(hop.key.as_bytes());
            noise.mix_hash(public.as_bytes());
            noise.mix_key(dh.as_bytes());
            let ciphertext = noise
                .encrypt_and_hash(&clear[..])
                .map_err(|_| Error::Authentication)?;
            let slot = record(&mut data, index);
            slot[..16].copy_from_slice(&hop.target.router.as_bytes()[..16]);
            slot[16..48].copy_from_slice(public.as_bytes());
            slot[48..].copy_from_slice(&ciphertext);
            states.push(State::derive(noise, index, endpoint)?);
        }
        for (i, state) in states.iter().enumerate().rev() {
            for later in &states[i + 1..] {
                state.mask(later.index, record(&mut data, later.index));
            }
        }
        Ok((
            Pending {
                states,
                count,
                reply,
                started: now,
                first: self.hops[0].target,
            },
            data,
        ))
    }
}
impl Pending {
    /// Consume the pending state exactly once. A dispatcher must correlate the
    /// outer reply ID before handing over ownership.
    pub fn finish(
        self,
        reply: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Established, Error> {
        if reply.kind() != Kind::ShortTunnelBuildReply || reply.id() != self.reply {
            return Err(Error::Reply);
        }
        if now
            .micros()
            .checked_sub(self.started.micros())
            .ok_or(Error::Time)?
            >= 30_000_000
            || time_status(reply.expires(), wall) != TimeStatus::Valid
        {
            return Err(Error::Time);
        }
        let bytes = reply.payload();
        if bytes.len() != 1 + self.count * SIZE || usize::from(bytes[0]) != self.count {
            return Err(Error::Length);
        }
        let mut data = Zeroizing::new(bytes.to_vec());
        let mut accepted = true;
        for (i, state) in self.states.iter().enumerate().rev() {
            let plain = Zeroizing::new(
                aead_decrypt(
                    &state.key,
                    &noise_nonce(state.index as u64),
                    &state.hash,
                    record(&mut data, state.index),
                )
                .map_err(|_| Error::Authentication)?,
            );
            if plain[..2] != [0, 0] {
                return Err(Error::Unsupported);
            }
            accepted &= plain[201] == 0;
            for prior in &self.states[..i] {
                state.mask(prior.index, record(&mut data, prior.index));
            }
        }
        if !accepted {
            return Err(Error::Rejected);
        }
        Ok(Established {
            last: now,
            layers: self.states.into_iter().map(|s| s.layer).collect(),
            first: self.first,
            started: self.started,
        })
    }
}
impl Established {
    /// Apply inverse layers in reverse route order. Transit hops then encrypt in
    /// forward order. Excludes the outer tunnel ID and any I2NP framing.
    pub fn prepare(&mut self, cell: &mut Cell, now: Monotonic) -> Result<Target, Error> {
        if now < self.last {
            return Err(Error::Time);
        }
        self.last = now;
        if now
            .micros()
            .checked_sub(self.started.micros())
            .ok_or(Error::Time)?
            >= 600_000_000
        {
            return Err(Error::Time);
        }
        for layer in self.layers.iter().rev() {
            layer.decrypt(cell);
        }
        Ok(self.first)
    }
}

fn nonzero_message_id() -> Result<MessageId, Error> {
    for _ in 0..8 {
        let value = u32::from_be_bytes(random_array::<4>().map_err(|_| Error::Entropy)?);
        if value != 0 {
            return Ok(MessageId::new(value));
        }
    }
    Err(Error::Entropy)
}

pub struct InboundPending {
    states: Vec<State>,
    count: usize,
    reply: MessageId,
    started: Monotonic,
    gateway: Target,
    local: Target,
}

pub struct InboundEstablished {
    last: Monotonic,
    layers: Vec<Layer>,
    gateway: Target,
    local: Target,
    started: Monotonic,
    latency_micros: u64,
}

impl Inbound {
    /// Build a short inbound tunnel request. The first hop carries the gateway
    /// flag; the last hop forwards the transformed ShortTunnelBuild response
    /// back to the local endpoint with the supplied reply message ID.
    pub fn request(
        self,
        reply: MessageId,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<(InboundPending, Vec<u8>), Error> {
        if reply.value() == 0 {
            return Err(Error::Reply);
        }
        let hops = self.hops();
        if hops.is_empty() {
            return Err(Error::Route);
        }
        let local = self.endpoint();
        let minutes = wall.minutes().map_err(|_| Error::Time)?;
        let count = if hops.len() <= 4 { 4 } else { 8 };
        let order = shuffle(count)?;
        let mut data = vec![0; 1 + count * SIZE];
        data[0] = count as u8;
        fill_random(&mut data[1..]).map_err(|_| Error::Entropy)?;
        let mut states = Vec::with_capacity(hops.len());
        for (i, hop) in hops.iter().enumerate() {
            let index = order[i];
            let next = if let Some(hop) = hops.get(i + 1) {
                hop.target
            } else {
                local
            };
            let mut clear = Zeroizing::new([0u8; 154]);
            clear[..4].copy_from_slice(&hop.target.tunnel.value().to_be_bytes());
            clear[4..8].copy_from_slice(&next.tunnel.value().to_be_bytes());
            clear[8..40].copy_from_slice(next.router.as_bytes());
            if i == 0 {
                clear[40] = 0x80;
            }
            clear[43] = 0;
            clear[44..48].copy_from_slice(&minutes.to_be_bytes());
            clear[48..52].copy_from_slice(&600u32.to_be_bytes());
            if i + 1 < hops.len() {
                let id = nonzero_message_id()?;
                clear[52..56].copy_from_slice(&id.value().to_be_bytes());
            } else {
                clear[52..56].copy_from_slice(&reply.value().to_be_bytes());
            }
            let ephemeral = X25519Private::generate().map_err(|_| Error::Entropy)?;
            let public = ephemeral.public_key();
            let dh = ephemeral.diffie_hellman(&hop.key).ok_or(Error::Key)?;
            let mut noise = init_noise_n(hop.key.as_bytes());
            noise.mix_hash(public.as_bytes());
            noise.mix_key(dh.as_bytes());
            let ciphertext = noise
                .encrypt_and_hash(&clear[..])
                .map_err(|_| Error::Authentication)?;
            let slot = record(&mut data, index);
            slot[..16].copy_from_slice(&hop.target.router.as_bytes()[..16]);
            slot[16..48].copy_from_slice(public.as_bytes());
            slot[48..].copy_from_slice(&ciphertext);
            states.push(State::derive(noise, index, false)?);
        }
        let gateway = hops[0].target;
        for (i, state) in states.iter().enumerate().rev() {
            for later in &states[i + 1..] {
                state.mask(later.index, record(&mut data, later.index));
            }
        }
        Ok((
            InboundPending {
                states,
                count,
                reply,
                started: now,
                gateway,
                local,
            },
            data,
        ))
    }
}

impl InboundPending {
    pub fn gateway(&self) -> Target {
        self.gateway
    }
    pub fn hops(&self) -> usize {
        self.states.len()
    }
    pub fn started(&self) -> Monotonic {
        self.started
    }
    pub fn endpoint(&self) -> Target {
        self.local
    }
    /// Consume the forwarded ShortTunnelBuild response exactly once.
    pub fn finish(
        self,
        response: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<InboundEstablished, Error> {
        if response.kind() != Kind::ShortTunnelBuild || response.id() != self.reply {
            return Err(Error::Reply);
        }
        if now
            .micros()
            .checked_sub(self.started.micros())
            .ok_or(Error::Time)?
            >= 30_000_000
            || time_status(response.expires(), wall) != TimeStatus::Valid
        {
            return Err(Error::Time);
        }
        let bytes = response.payload();
        if bytes.len() != 1 + self.count * SIZE || usize::from(bytes[0]) != self.count {
            return Err(Error::Length);
        }
        let mut data = Zeroizing::new(bytes.to_vec());
        let mut accepted = true;
        for (i, state) in self.states.iter().enumerate().rev() {
            let plain = Zeroizing::new(
                aead_decrypt(
                    &state.key,
                    &noise_nonce(state.index as u64),
                    &state.hash,
                    record(&mut data, state.index),
                )
                .map_err(|_| Error::Authentication)?,
            );
            if plain[..2] != [0, 0] {
                return Err(Error::Unsupported);
            }
            accepted &= plain[201] == 0;
            for prior in &self.states[..i] {
                state.mask(prior.index, record(&mut data, prior.index));
            }
        }
        if !accepted {
            return Err(Error::Rejected);
        }
        let latency_micros = now.micros().saturating_sub(self.started.micros());
        Ok(InboundEstablished {
            last: now,
            layers: self.states.into_iter().map(|s| s.layer).collect(),
            gateway: self.gateway,
            local: self.local,
            started: self.started,
            latency_micros,
        })
    }
}

impl InboundEstablished {
    pub fn hops(&self) -> usize {
        self.layers.len()
    }
    pub fn started(&self) -> Monotonic {
        self.started
    }
    /// Measured build round-trip latency rounded to milliseconds.
    pub fn latency_ms(&self) -> u32 {
        u32::try_from(self.latency_micros.saturating_add(500) / 1000).unwrap_or(u32::MAX)
    }
    /// Inbound tunnels are rebuilt after their 600 s validity window.
    pub fn expired(&self, now: Monotonic) -> bool {
        now < self.started || now.micros().saturating_sub(self.started.micros()) >= 600_000_000
    }
    pub fn gateway(&self) -> Target {
        self.gateway
    }
    pub fn endpoint(&self) -> Target {
        self.local
    }
    pub fn local_id(&self) -> TunnelId {
        self.local.tunnel
    }
    /// Decrypt all hop layers in reverse order for a locally terminated inbound
    /// tunnel cell.
    pub fn open_cell(
        &mut self,
        cell: &mut crate::crypto::Cell,
        now: Monotonic,
    ) -> Result<(), Error> {
        if now < self.last {
            return Err(Error::Time);
        }
        self.last = now;
        if now
            .micros()
            .checked_sub(self.started.micros())
            .ok_or(Error::Time)?
            >= 600_000_000
        {
            return Err(Error::Time);
        }
        for layer in self.layers.iter().rev() {
            layer.decrypt(cell);
        }
        Ok(())
    }
}

/// Outcome of relaying one ShortTunnelBuild request at this router.
pub enum RelayAction {
    /// Non-endpoint hop: forward transformed build payload to `next`.
    Forward {
        next: RouterHash,
        id: MessageId,
        payload: Vec<u8>,
    },
    /// Endpoint hop: return transformed build reply to `to`/`tunnel`. The
    /// caller seals the reply with the one-time `garlic_tag`/`garlic_key` and
    /// sends it as a TunnelGateway to a remote reply router.
    Reply {
        to: RouterHash,
        tunnel: TunnelId,
        id: MessageId,
        payload: Vec<u8>,
        garlic_tag: [u8; 8],
        garlic_key: [u8; 32],
    },
}

/// Process one incoming ShortTunnelBuild payload. The caller supplies this
/// router's X25519 static key, identity hash, authenticated previous peer and
/// optional transit registry. On success the router's slot is decrypted,
/// transit/endpoint admission is attempted in `registry`, reply records are
/// encrypted and the next forwarding action is returned.
pub fn relay_short_build(
    data: &[u8],
    local_key: &X25519Private,
    local_router: &RouterHash,
    wall: Timestamp,
    now: Monotonic,
    previous: RouterHash,
    registry: Option<&mut crate::transit::Registry>,
) -> Result<RelayAction, Error> {
    if data.is_empty() {
        return Err(Error::Length);
    }
    let count = usize::from(data[0]);
    if !(1..=8).contains(&count) || data.len() != 1 + count * SIZE {
        return Err(Error::Length);
    }
    let mut bytes = Zeroizing::new(data.to_vec());
    let prefix = &local_router.as_bytes()[..16];
    let idx = (0..count)
        .find(|&j| &record(&mut bytes, j)[..16] == prefix)
        .ok_or(Error::Route)?;
    let (x, ciphertext) = {
        let slot = record(&mut bytes, idx);
        let x: [u8; 32] = slot[16..48].try_into().expect("fixed slot key");
        (x, slot[48..].to_vec())
    };
    let key_public = local_key.public_key();
    let mut noise = init_noise_n(key_public.as_bytes());
    let peer_keys = ghosts_i2p_crypto::modern::x25519::X25519Public::from_bytes(x);
    noise.mix_hash(peer_keys.as_bytes());
    let secret = local_key.diffie_hellman(&peer_keys).ok_or(Error::Key)?;
    noise.mix_key(secret.as_bytes());
    let clear = Zeroizing::new(
        noise
            .decrypt_and_hash(&ciphertext)
            .map_err(|_| Error::Authentication)?,
    );
    if clear.len() != 154 {
        return Err(Error::Length);
    }
    let receive_id = u32::from_be_bytes(clear[0..4].try_into().expect("fixed"));
    let next_id = u32::from_be_bytes(clear[4..8].try_into().expect("fixed"));
    let next_router = RouterHash::from_bytes(clear[8..40].try_into().expect("fixed ident"));
    let flags = clear[40];
    if flags & !0xc0 != 0 || clear[43] != 0 {
        return Err(Error::Unsupported);
    }
    let endpoint = flags & 0x40 != 0;
    let request_minutes = u32::from_be_bytes(clear[44..48].try_into().expect("fixed minutes"));
    let expiration = u32::from_be_bytes(clear[48..52].try_into().expect("fixed expiry"));
    let send_id = MessageId::new(u32::from_be_bytes(
        clear[52..56].try_into().expect("fixed msg id"),
    ));
    if receive_id == 0 || expiration == 0 || send_id.value() == 0 {
        return Err(Error::Route);
    }
    let now_minutes = wall.minutes().map_err(|_| Error::Time)?;
    if now_minutes < request_minutes || now_minutes > request_minutes.saturating_add(expiration) {
        return Err(Error::Time);
    }
    if !endpoint && next_router == *local_router {
        return Err(Error::Route);
    }
    let parts = derive_parts(&noise, endpoint)?;
    let reply_key = parts.reply_key;
    let hash = parts.hash;
    let layer_key = parts.layer_key;
    let layer_iv = parts.layer_iv;
    let target = Target {
        router: next_router,
        tunnel: TunnelId::new(next_id),
    };
    let mut ret_code = 0u8;
    if let Some(registry) = registry {
        let accepted = if endpoint {
            registry
                .admit_endpoint(
                    previous,
                    TunnelId::new(receive_id),
                    Layer::new(layer_key, layer_iv)?,
                    now,
                )
                .is_ok()
        } else {
            if !target.valid() {
                false
            } else {
                registry
                    .admit_relay(
                        previous,
                        TunnelId::new(receive_id),
                        target,
                        flags & 0x80 != 0,
                        Layer::new(layer_key, layer_iv)?,
                        now,
                    )
                    .is_ok()
            }
        };
        if !accepted {
            ret_code = 30;
        }
    } else {
        ret_code = 30;
    }
    for j in 0..count {
        let slot = record(&mut bytes, j);
        let nonce = noise_nonce(j as u64);
        if j == idx {
            let mut plain = [0u8; SIZE - 16];
            plain[201] = ret_code;
            let encrypted = aead_encrypt(&reply_key, &nonce, &hash, &plain)
                .map_err(|_| Error::Authentication)?;
            if encrypted.len() != SIZE {
                return Err(Error::Length);
            }
            slot.copy_from_slice(&encrypted);
        } else {
            chacha20_xor_with_counter(&reply_key, 1, &nonce, slot);
        }
    }
    let payload = bytes.to_vec();
    if endpoint {
        let (garlic_key, garlic_tag) = parts.garlic.ok_or(Error::Key)?;
        Ok(RelayAction::Reply {
            to: next_router,
            tunnel: target.tunnel,
            id: send_id,
            payload,
            garlic_tag,
            garlic_key: *garlic_key,
        })
    } else {
        Ok(RelayAction::Forward {
            next: next_router,
            id: send_id,
            payload,
        })
    }
}

#[cfg(test)]
mod tests;
