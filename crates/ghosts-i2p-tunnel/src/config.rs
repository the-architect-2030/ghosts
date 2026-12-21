use crate::Error;
use ghosts_i2p_core::wire::{RouterHash, TunnelId};
use ghosts_i2p_crypto::modern::x25519::X25519Public;

pub const MAX_HOPS: usize = 8;
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub router: RouterHash,
    pub tunnel: TunnelId,
}
impl Target {
    pub(crate) fn valid(&self) -> bool {
        self.router.as_bytes() != &[0; 32] && self.tunnel.value() != 0
    }
}
/// Public encryption keys must come from independently verified RouterInfos.
pub struct Hop {
    pub target: Target,
    pub key: X25519Public,
}
pub struct Outbound {
    pub(crate) hops: Vec<Hop>,
    pub(crate) reply: Target,
}
impl Outbound {
    pub fn new(hops: Vec<Hop>, reply: Target) -> Result<Self, Error> {
        if !(1..=MAX_HOPS).contains(&hops.len()) || !reply.valid() {
            return Err(Error::Route);
        }
        for (i, h) in hops.iter().enumerate() {
            if !h.target.valid()
                || h.key.as_bytes() == &[0; 32]
                || h.key.as_bytes()[31] & 128 != 0
                || h.target.router == reply.router
                || hops[..i].iter().any(|p| {
                    p.target.router == h.target.router
                        || p.target.tunnel == h.target.tunnel
                        || p.key.as_bytes() == h.key.as_bytes()
                })
            {
                return Err(Error::Route);
            }
        }
        Ok(Self { hops, reply })
    }
}

/// Inbound route shape: hops run from the gateway to the local endpoint. The
/// caller has already verified RouterInfos and allocated each tunnel ID.
pub struct Inbound {
    hops: Vec<Hop>,
    local: Target,
}
impl Inbound {
    pub fn new(hops: Vec<Hop>, local: Target) -> Result<Self, Error> {
        if !(1..=MAX_HOPS).contains(&hops.len()) || !local.valid() {
            return Err(Error::Route);
        }
        for (i, h) in hops.iter().enumerate() {
            if !h.target.valid()
                || h.key.as_bytes() == &[0; 32]
                || h.key.as_bytes()[31] & 128 != 0
                || h.target.router == local.router
                || hops[..i].iter().any(|p| {
                    p.target.router == h.target.router
                        || p.target.tunnel == h.target.tunnel
                        || p.key.as_bytes() == h.key.as_bytes()
                })
            {
                return Err(Error::Route);
            }
        }
        Ok(Self { hops, local })
    }
    pub fn hops(&self) -> &[Hop] {
        &self.hops
    }
    pub fn gateway(&self) -> Target {
        self.hops[0].target
    }
    pub fn endpoint(&self) -> Target {
        self.local
    }
    pub fn len(&self) -> usize {
        self.hops.len()
    }
    pub fn is_empty(&self) -> bool {
        self.hops.is_empty()
    }
}
