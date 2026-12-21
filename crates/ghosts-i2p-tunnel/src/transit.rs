//! Participant-only offline transit table. A trusted admission layer must
//! validate each build and bind its previous peer before installing a layer.
use crate::{
    Error,
    config::Target,
    crypto::{Cell, Layer, ReplayGuard},
};
use ghosts_i2p_core::{
    limits::TokenBucket,
    time::{Monotonic, Timestamp},
    wire::{MessageId, RouterHash, TunnelId},
};
use ghosts_i2p_crypto::modern::rng::random_array;
use ghosts_i2p_protocol::i2np::{Format, Kind, Message, Payload, tunnel_data};
use std::collections::BTreeMap;

pub struct Policy {
    pub enabled: bool,
    pub tunnels: usize,
    pub per_peer: usize,
    pub bytes_per_second: u64,
    pub peer_bytes_per_second: u64,
    pub burst: u64,
    pub cells_per_tunnel: usize,
}
struct Participant {
    previous: RouterHash,
    next: Option<Target>,
    endpoint: bool,
    gateway: bool,
    layer: Layer,
    start: Monotonic,
    guard: ReplayGuard,
}

/// Result of forwarding or decrypting one `TunnelData` cell.
pub enum Forwarded {
    /// Encrypted next-hop full I2NP frame and its destination router.
    Transit(RouterHash, Vec<u8>),
    /// Final decrypted 1024-byte cell at an endpoint tunnel.
    Endpoint(Box<[u8; 1024]>),
}
struct Peer {
    count: usize,
    rate: TokenBucket,
}
pub struct Registry {
    local: RouterHash,
    policy: Policy,
    clock: Monotonic,
    table: BTreeMap<TunnelId, Participant>,
    peers: BTreeMap<RouterHash, Peer>,
    rate: TokenBucket,
    draining: bool,
}
impl Registry {
    pub fn new(local: RouterHash, policy: Policy, now: Monotonic) -> Result<Self, Error> {
        if local.as_bytes() == &[0; 32]
            || !(2..=25_000).contains(&policy.tunnels)
            || !(1..=policy.tunnels).contains(&policy.per_peer)
            || policy.burst < 1028
            || policy.peer_bytes_per_second == 0
            || policy.cells_per_tunnel == 0
            || policy.cells_per_tunnel > 1_048_576 / policy.tunnels
        {
            return Err(Error::Capacity);
        }
        let rate = TokenBucket::new(policy.burst, policy.bytes_per_second, now)
            .map_err(|_| Error::Capacity)?;
        Ok(Self {
            local,
            policy,
            clock: now,
            table: BTreeMap::new(),
            peers: BTreeMap::new(),
            rate,
            draining: false,
        })
    }
    fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::Time);
        }
        self.clock = now;
        Ok(())
    }
    pub fn active_count(&self) -> usize {
        self.table.len()
    }

    pub fn expire(&mut self, now: Monotonic) -> Result<usize, Error> {
        self.advance(now)?;
        let before = self.table.len();
        self.table.retain(|_, p| {
            if now.micros() - p.start.micros() < 600_000_000 {
                return true;
            }
            self.peers
                .get_mut(&p.previous)
                .expect("participant owner")
                .count -= 1;
            false
        });
        self.peers.retain(|_, p| p.count > 0);
        Ok(before - self.table.len())
    }
    #[allow(clippy::too_many_arguments)]
    fn admit_inner(
        &mut self,
        previous: RouterHash,
        receive: TunnelId,
        next: Option<Target>,
        endpoint: bool,
        gateway: bool,
        layer: Layer,
        now: Monotonic,
    ) -> Result<(), Error> {
        if self.draining || !self.policy.enabled {
            return Err(Error::Rejected);
        }
        self.expire(now)?;
        if previous == self.local
            || previous.as_bytes() == &[0; 32]
            || receive.value() == 0
            || endpoint != next.is_none()
        {
            return Err(Error::Route);
        }
        if let Some(next) = next
            && (!next.valid() || (!gateway && next.router == previous) || next.router == self.local)
        {
            return Err(Error::Route);
        }
        if self.table.contains_key(&receive) {
            return Err(Error::Conflict);
        }
        if self.table.len() >= self.policy.tunnels {
            return Err(Error::Capacity);
        }
        let guard = ReplayGuard::new(self.policy.cells_per_tunnel)?;
        let peer = self.peers.entry(previous).or_insert(Peer {
            count: 0,
            rate: TokenBucket::new(self.policy.burst, self.policy.peer_bytes_per_second, now)
                .map_err(|_| Error::Capacity)?,
        });
        if peer.count >= self.policy.per_peer {
            return Err(Error::Capacity);
        }
        peer.count += 1;
        self.table.insert(
            receive,
            Participant {
                previous,
                next,
                endpoint,
                gateway,
                layer,
                start: now,
                guard,
            },
        );
        Ok(())
    }
    pub fn admit(
        &mut self,
        previous: RouterHash,
        receive: TunnelId,
        next: Target,
        layer: Layer,
        now: Monotonic,
    ) -> Result<(), Error> {
        self.admit_inner(previous, receive, Some(next), false, false, layer, now)
    }
    pub fn admit_relay(
        &mut self,
        previous: RouterHash,
        receive: TunnelId,
        next: Target,
        gateway: bool,
        layer: Layer,
        now: Monotonic,
    ) -> Result<(), Error> {
        self.admit_inner(previous, receive, Some(next), false, gateway, layer, now)
    }
    pub fn admit_endpoint(
        &mut self,
        previous: RouterHash,
        receive: TunnelId,
        layer: Layer,
        now: Monotonic,
    ) -> Result<(), Error> {
        self.admit_inner(previous, receive, None, true, false, layer, now)
    }
    /// Pack an incoming TunnelGateway I2NP message into one or more tunnel cells
    /// at a gateway-enabled inbound tunnel and apply the gateway hop layer.
    /// Returns `(next_router, full I2NP frame)` for each cell.
    pub fn gateway_message(
        &mut self,
        receive: TunnelId,
        inner: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Vec<(RouterHash, Vec<u8>)>, Error> {
        self.advance(now)?;
        let p = self.table.get_mut(&receive).ok_or(Error::Route)?;
        if !p.gateway || p.endpoint {
            return Err(Error::Route);
        }
        if now.micros() - p.start.micros() >= 600_000_000 {
            return Err(Error::Time);
        }
        let next = p.next.ok_or(Error::Route)?;
        let packed =
            crate::data::pack(crate::data::Delivery::Local, inner).map_err(|_| Error::Message)?;
        if packed.is_empty() || packed.len() > 64 {
            return Err(Error::Length);
        }
        let mut out = Vec::with_capacity(packed.len());
        for cell in packed {
            self.rate.take(0, now).map_err(|_| Error::Time)?;
            if self.rate.available() < 1028 {
                return Err(Error::Capacity);
            }
            let id = MessageId::new(u32::from_be_bytes(
                random_array().map_err(|_| Error::Entropy)?,
            ));
            let mut bytes = *cell.cell();
            p.layer.encrypt(&mut bytes);
            self.rate.take(1028, now).map_err(|_| Error::Capacity)?;
            let payload = tunnel_data(next.tunnel, &bytes).map_err(|_| Error::Route)?;
            let message = Message::new(Kind::TunnelData, id, inner.expires(), &payload)
                .map_err(|_| Error::Message)?;
            out.push((
                next.router,
                message.encode(Format::Full).map_err(|_| Error::Message)?,
            ));
        }
        let _ = wall;
        Ok(out)
    }

    /// Returns one full I2NP frame for transit or the final cell for an endpoint
    /// tunnel. Never queues or makes a connection.
    pub fn forward_message(
        &mut self,
        source: RouterHash,
        msg: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Forwarded, Error> {
        self.advance(now)?;
        if msg.kind() != Kind::TunnelData {
            return Err(Error::Message);
        }
        let Payload::TunnelData { tunnel, block } = msg.decode(wall).map_err(|_| Error::Message)?
        else {
            return Err(Error::Message);
        };
        let p = self.table.get_mut(&tunnel).ok_or(Error::Route)?;
        if p.previous != source {
            return Err(Error::Route);
        }
        if now.micros() - p.start.micros() >= 600_000_000 {
            return Err(Error::Time);
        }
        let peer = &mut self.peers.get_mut(&source).expect("participant owner").rate;
        for rate in [&mut self.rate, &mut *peer] {
            rate.take(0, now).map_err(|_| Error::Time)?;
            if rate.available() < 1028 {
                return Err(Error::Capacity);
            }
        }
        let id = MessageId::new(u32::from_be_bytes(
            random_array().map_err(|_| Error::Entropy)?,
        ));
        let mut cell: Cell = block.try_into().map_err(|_| Error::Length)?;
        p.guard.accept(&cell)?;
        self.rate.take(1028, now).map_err(|_| Error::Capacity)?;
        peer.take(1028, now).map_err(|_| Error::Capacity)?;
        p.layer.encrypt(&mut cell);
        if p.endpoint {
            return Ok(Forwarded::Endpoint(Box::new(cell)));
        }
        let next = p.next.ok_or(Error::Route)?;
        let payload = tunnel_data(next.tunnel, &cell).map_err(|_| Error::Route)?;
        let out = Message::new(Kind::TunnelData, id, msg.expires(), &payload)
            .map_err(|_| Error::Message)?;
        Ok(Forwarded::Transit(
            next.router,
            out.encode(Format::Full).map_err(|_| Error::Message)?,
        ))
    }

    /// Compatibility wrapper returning only transit forwarding results.
    pub fn forward(
        &mut self,
        source: RouterHash,
        msg: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<(RouterHash, Vec<u8>), Error> {
        match self.forward_message(source, msg, wall, now)? {
            Forwarded::Transit(router, frame) => Ok((router, frame)),
            Forwarded::Endpoint(_) => Err(Error::Route),
        }
    }
    pub fn drain(&mut self) {
        self.draining = true;
    }
    pub fn shutdown(&mut self) {
        self.drain();
        self.table.clear();
        self.peers.clear();
    }
}
