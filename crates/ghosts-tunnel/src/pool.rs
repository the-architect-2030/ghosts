//! Offline outbound pool. One management turn starts at most one build.
//! The caller verifies candidate identity/key bindings and delivers replies.
use crate::{
    Error,
    build::{Established, Pending},
    config::{Hop, Outbound, Target},
    data::{Delivery, Packed, pack},
};
use ghosts_core::{
    time::{Monotonic, Timestamp},
    wire::{MessageId, RouterHash, TunnelId},
};
use ghosts_crypto::modern::{rng::random_array, x25519::X25519Public};
use ghosts_netdb::{
    profiles::{Error as ProfileError, Profiles},
    requests::{Attempt, Requests},
    selection::{Candidate, PathPolicy, select_path_with_policy},
};
use ghosts_protocol::i2np::{Kind, Message, TimeStatus, time_status};
use std::collections::VecDeque;

const SECOND: u64 = 1_000_000;
pub struct Peer {
    pub candidate: Candidate,
    pub key: X25519Public,
}
pub struct Request {
    pub first: RouterHash,
    pub reply: MessageId,
    pub payload: Vec<u8>,
    /// Endpoint reply credential `(tag, key)` for the build, when the reply
    /// target differs from the endpoint hop. Must be registered before sending.
    pub reply_credential: Option<([u8; 8], [u8; 32])>,
}
struct Waiting {
    id: MessageId,
    started: Monotonic,
    build: Pending,
}
struct Live {
    started: Monotonic,
    path: Established,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelInfo {
    pub first: RouterHash,
    pub hops: usize,
    pub age_micros: u64,
}
pub struct Pool {
    local: RouterHash,
    quantity: usize,
    hops: usize,
    clock: Monotonic,
    next: u64,
    waiting: Vec<Waiting>,
    live: VecDeque<Live>,
    draining: bool,
    started_builds: u64,
    successful_builds: u64,
}
fn number() -> Result<u32, Error> {
    let bytes = random_array().map_err(|_| Error::Entropy)?;
    let n = u32::from_be_bytes(bytes);
    if n == 0 {
        return Err(Error::Entropy);
    }
    Ok(n)
}
impl Pool {
    pub fn new(local: RouterHash, quantity: usize, hops: usize) -> Result<Self, Error> {
        if !(1..=16).contains(&quantity) || !(1..=8).contains(&hops) || local.as_bytes() == &[0; 32]
        {
            return Err(Error::Route);
        }
        Ok(Self {
            local,
            quantity,
            hops,
            clock: Monotonic::from_micros(0),
            next: 0,
            waiting: Vec::new(),
            live: VecDeque::new(),
            draining: false,
            started_builds: 0,
            successful_builds: 0,
        })
    }
    pub fn pending(&self) -> usize {
        self.waiting.len()
    }
    pub fn active(&self) -> usize {
        self.live.len()
    }
    /// Total build requests emitted and successfully authenticated replies.
    pub fn build_stats(&self) -> (u64, u64) {
        (self.started_builds, self.successful_builds)
    }
    /// Successful-build percentage in millionths of a percent (0..=100_000_000).
    pub fn creation_success_rate_micros(&self) -> Option<u32> {
        if self.started_builds == 0 {
            return None;
        }
        let value = self
            .successful_builds
            .min(self.started_builds)
            .saturating_mul(100_000_000)
            / self.started_builds;
        Some(value as u32)
    }
    pub fn active_statuses(&self, now: Monotonic) -> Vec<TunnelInfo> {
        self.live
            .iter()
            .map(|live| TunnelInfo {
                first: live.path.first().router,
                hops: live.path.hops(),
                age_micros: now.micros().saturating_sub(live.path.started().micros()),
            })
            .collect()
    }
    pub fn pending_statuses(&self, now: Monotonic) -> Vec<TunnelInfo> {
        self.waiting
            .iter()
            .map(|waiting| TunnelInfo {
                first: waiting.build.first().router,
                hops: waiting.build.hops(),
                age_micros: now
                    .micros()
                    .saturating_sub(waiting.build.started().micros()),
            })
            .collect()
    }
    pub fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::Time);
        }
        self.clock = now;
        self.waiting
            .retain(|w| now.micros() - w.started.micros() < 30 * SECOND);
        self.live
            .retain(|l| now.micros() - l.started.micros() < 600 * SECOND);
        Ok(())
    }
    /// Reserve one turn even if no eligible route exists. No partial routes,
    /// zero-hop fallback or immediate retry on failure.
    pub fn tick(
        &mut self,
        profiles: &mut Profiles,
        peers: &[Peer],
        reply: Target,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Option<Request>, Error> {
        self.tick_with_policy(profiles, peers, reply, wall, now, &PathPolicy::default())
    }

    /// Start one build using optional explicit/trusted/ordering destination
    /// policy. Explicit peers may shorten the actual route to the list length.
    pub fn tick_with_policy(
        &mut self,
        profiles: &mut Profiles,
        peers: &[Peer],
        reply: Target,
        wall: Timestamp,
        now: Monotonic,
        policy: &PathPolicy,
    ) -> Result<Option<Request>, Error> {
        self.advance(now)?;
        if self.draining || self.next > now.micros() || self.waiting.len() >= 3 {
            return Ok(None);
        }
        let fresh = self
            .live
            .iter()
            .filter(|l| now.micros() - l.started.micros() < 540 * SECOND)
            .count();
        if fresh + self.waiting.len() >= self.quantity {
            return Ok(None);
        }
        self.next = now.micros().checked_add(10 * SECOND).ok_or(Error::Time)?;
        if peers.len() > 1024 || !reply.valid() {
            return Err(Error::Route);
        }
        let candidates: Vec<_> = peers.iter().map(|p| p.candidate).collect();
        let route = select_path_with_policy(
            profiles,
            self.local,
            &candidates,
            &[reply.router],
            self.hops,
            now,
            policy,
        )
        .map_err(|e| match e {
            ProfileError::Clock => Error::Time,
            ProfileError::Entropy => Error::Entropy,
            _ => Error::Route,
        })?;
        let Some(&first) = route.first() else {
            return Err(Error::Route);
        };
        let mut hops = Vec::with_capacity(route.len());
        for router in route {
            let key = peers
                .iter()
                .find(|p| p.candidate.peer == router)
                .ok_or(Error::Route)?
                .key;
            hops.push(Hop {
                target: Target {
                    router,
                    tunnel: TunnelId::new(number()?),
                },
                key,
            });
        }
        let id = MessageId::new(number()?);
        if self.waiting.iter().any(|w| w.id == id) {
            return Err(Error::Reply);
        }
        let (build, payload) = Outbound::new(hops, reply)?.request(id, wall, now)?;
        let reply_credential = build.reply_credential();
        self.waiting.push(Waiting {
            id,
            started: now,
            build,
        });
        self.started_builds = self.started_builds.saturating_add(1);
        Ok(Some(Request {
            first,
            reply: id,
            payload,
            reply_credential,
        }))
    }
    /// Only a matching reply may consume pending state. Replace the oldest
    /// retiring path after successful authentication, never on failure.
    pub fn finish(
        &mut self,
        msg: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<(), Error> {
        self.advance(now)?;
        if msg.kind() != Kind::ShortTunnelBuildReply
            || time_status(msg.expires(), wall) != TimeStatus::Valid
        {
            return Err(Error::Reply);
        }
        let idx = self
            .waiting
            .iter()
            .position(|p| p.id == msg.id())
            .ok_or(Error::Reply)?;
        let w = self.waiting.swap_remove(idx);
        let path = w.build.finish(msg, wall, now)?;
        if self.live.len() == self.quantity {
            let (idx, _) = self
                .live
                .iter()
                .enumerate()
                .min_by_key(|(_, l)| l.started)
                .expect("nonempty pool");
            self.live.remove(idx);
        }
        self.live.push_back(Live {
            started: w.started,
            path,
        });
        self.successful_builds = self.successful_builds.saturating_add(1);
        Ok(())
    }
    /// All fragments of one message use exactly one path, even across rotation.
    pub fn prepare(
        &mut self,
        cells: Vec<Packed>,
        now: Monotonic,
    ) -> Result<Vec<(RouterHash, [u8; 1028])>, Error> {
        self.advance(now)?;
        if !(1..=64).contains(&cells.len()) {
            return Err(Error::Length);
        }
        let live = self.live.front_mut().ok_or(Error::Route)?;
        let items = cells
            .into_iter()
            .map(|cell| cell.prepare(&mut live.path, now))
            .collect();
        self.live.rotate_left(1);
        items
    }
    /// Build a tunneled RouterInfo lookup. No direct-send fallback. Check
    /// pool availability before consuming the attempt's one emission.
    pub fn lookup(
        &mut self,
        requests: &mut Requests,
        attempt: Attempt,
        inbound: Target,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<(RouterHash, [u8; 1028]), Error> {
        self.advance(now)?;
        if self.live.is_empty() || inbound.router == self.local || attempt.peer() == self.local {
            return Err(Error::Route);
        }
        let expires = Timestamp::from_millis(wall.millis().checked_add(10_000).ok_or(Error::Time)?);
        let id = MessageId::new(number()?);
        let query = requests
            .router_query(attempt, inbound.router, inbound.tunnel, now)
            .map_err(|e| match e {
                ghosts_netdb::requests::Error::Clock => Error::Time,
                ghosts_netdb::requests::Error::InvalidRoute => Error::Route,
                _ => Error::Reply,
            })?;
        let payload = query.encode().map_err(|_| Error::Message)?;
        let msg = Message::new(Kind::DatabaseLookup, id, expires, &payload)
            .map_err(|_| Error::Message)?;
        // At most four exclusions: this subset always fits a single cell.
        let mut cells = pack(Delivery::Router(attempt.peer()), &msg)?;
        if cells.len() != 1 {
            return Err(Error::Length);
        }
        let result = cells.pop().expect("single lookup").prepare(
            &mut self.live.front_mut().expect("checked live path").path,
            now,
        )?;
        self.live.rotate_left(1);
        Ok(result)
    }

    pub fn drain(&mut self) {
        self.draining = true;
        self.waiting.clear();
    }
    pub fn shutdown(&mut self) {
        self.drain();
        self.live.clear();
    }
}
