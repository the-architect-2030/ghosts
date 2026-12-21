//! Offline RouterInfo attempts. The caller binds the encryption key to
//! the expected peer and supplies the return tunnel and verification policy.
use super::{Error, PendingReply, ReplyKey, seal_router};
use ghosts_i2p_core::{
    time::{Monotonic, Timestamp},
    wire::{Hash32, MessageId, RouterHash},
};
use ghosts_i2p_crypto::modern::{rng::fill_random, x25519::X25519Public};
use ghosts_i2p_protocol::{
    i2np::{
        FULL_HEADER, Format, Kind, Lookup, LookupKind, Message, Payload, ReplyEncryption,
        SearchReply, StoreRecord,
    },
    lease_set::{LeaseSet, STANDARD},
    router_info::RouterInfo,
};
use std::{
    collections::{BTreeMap, btree_map::VacantEntry},
    time::Duration,
};
use zeroize::Zeroizing;

pub struct Query {
    pub peer: RouterHash,
    pub id: MessageId,
    pub expires: Timestamp,
    pub until: Monotonic,
    pub network: u8,
    pub max_age: Duration,
    pub future_skew: Duration,
}
pub struct Pending {
    query: Query,
    target: Hash32,
    lease_set: bool,
    reply: PendingReply,
}
pub enum Answer {
    /// Candidate hints only. Source field matched; caller must vet candidates.
    Hints(SearchReply),
    /// Signature, network, publication window and requested identity matched.
    Router(Vec<u8>),
    /// Signed, current standard LeaseSet for the requested destination hash.
    Leases(Vec<u8>),
    /// Outer-verified encrypted LeaseSet2 for a blinded store hash; caller
    /// decrypts with its blinded key/client secret and validates the inner set.
    EncryptedLeases(Vec<u8>),
}
impl Query {
    fn prepare(
        self,
        lookup: Lookup<'_>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<(Zeroizing<Vec<u8>>, Pending), Error> {
        if !matches!(lookup.kind, LookupKind::RouterInfo | LookupKind::LeaseSet)
            || lookup.tunnel.is_none()
            || lookup.encryption.is_some()
            || lookup.from == self.peer
            || lookup.from.as_bytes() == &[0; 32]
            || self.peer.as_bytes() == &[0; 32]
            || lookup.key.is_zero()
        {
            return Err(Error::Invalid);
        }
        let mut key = Zeroizing::new([0; 32]);
        let mut tag = [0; 8];
        fill_random(&mut *key).map_err(|_| Error::Entropy)?;
        fill_random(&mut tag).map_err(|_| Error::Entropy)?;
        let target = lookup.key;
        let lease_set = lookup.kind == LookupKind::LeaseSet;
        let payload = Lookup {
            encryption: Some(ReplyEncryption::Ecies {
                session: &key,
                tags: &[tag],
            }),
            ..lookup
        }
        .encode()
        .map_err(|_| Error::Invalid)?;
        let reply = ReplyKey::new(key, tag)?.expect(now, self.until)?;
        let _ = wall;
        Ok((
            payload,
            Pending {
                query: self,
                target,
                lease_set,
                reply,
            },
        ))
    }
    /// Attach one newly generated reply credential to an unencrypted M19 lookup
    /// and wrap it in Noise_N router garlic. Return only ciphertext and a
    /// non-cloneable pending attempt.
    pub fn seal(
        self,
        lookup: Lookup<'_>,
        public: &X25519Public,
        wall: Timestamp,
        now: Monotonic,
        budget: usize,
    ) -> Result<(Vec<u8>, Pending), Error> {
        let (payload, pending) = self.prepare(lookup, wall, now)?;
        let msg = Message::new(
            Kind::DatabaseLookup,
            pending.query.id,
            pending.query.expires,
            &payload,
        )
        .map_err(|_| Error::Length)?;
        let wire = seal_router(public, msg, wall, budget)?;
        Ok((wire, pending))
    }
    /// Build only the DatabaseLookup payload with an ECIES reply credential.
    /// Used when the query itself travels through a tunnel to an arbitrary
    /// floodfill hash without requiring that router's encryption key.
    pub fn prepare_plain(
        self,
        lookup: Lookup<'_>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<(Zeroizing<Vec<u8>>, Pending), Error> {
        self.prepare(lookup, wall, now)
    }
}
impl Pending {
    pub fn expire(&mut self, now: Monotonic) -> Result<bool, Error> {
        self.reply.expire(now)
    }
    /// Even an authenticated mismatch spends the one-time key.
    pub fn open(
        &mut self,
        outer: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Answer, Error> {
        self.reply.open(outer, wall, now, |msg| {
            match msg.decode(wall).map_err(|_| Error::Invalid)? {
                Payload::SearchReply(hints)
                    if hints.key == self.target && hints.from == self.query.peer =>
                {
                    Ok(Answer::Hints(hints))
                }
                Payload::Store(store) if store.key == self.target && store.reply.is_none() => {
                    if self.lease_set {
                        match store.record {
                            StoreRecord::Leases(lease) => {
                                let raw = lease.raw_bytes().to_vec();
                                let parsed =
                                    LeaseSet::parse(STANDARD, &raw).map_err(|_| Error::Invalid)?;
                                parsed
                                    .verify(wall, self.query.future_skew)
                                    .map_err(|_| Error::Invalid)?;
                                Ok(Answer::Leases(raw))
                            }
                            StoreRecord::EncryptedLeaseSet(encrypted) => {
                                if encrypted.store_hash() != *self.target.as_bytes() {
                                    return Err(Error::Invalid);
                                }
                                encrypted
                                    .verify_outer(wall, self.query.future_skew)
                                    .map_err(|_| Error::Invalid)?;
                                Ok(Answer::EncryptedLeases(encrypted.raw().to_vec()))
                            }
                            _ => Err(Error::Invalid),
                        }
                    } else {
                        let StoreRecord::Router(raw) = store.record else {
                            return Err(Error::Invalid);
                        };
                        RouterInfo::parse(&raw)
                            .map_err(|_| Error::Invalid)?
                            .verify_envelope(
                                self.query.network,
                                wall,
                                self.query.max_age,
                                self.query.future_skew,
                            )
                            .map_err(|_| Error::Invalid)?;
                        Ok(Answer::Router(raw))
                    }
                }
                _ => Err(Error::Invalid),
            }
        })?
    }
}

/// Local only, scoped to a single registry and never derived from a wire ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attempt(u64);

/// A verified envelope spends its attempt even when the inner answer fails.
pub struct Completion {
    pub attempt: Attempt,
    pub answer: Result<Answer, Error>,
}

/// Immediate queue handoff. An exclusive vacant entry guarantees registration
/// cannot fail after acceptance. Dropping the guard wipes the pending key.
#[must_use = "commit only after the outbound queue accepts the ciphertext"]
pub struct Handoff<'a> {
    slot: VacantEntry<'a, [u8; 8], (Attempt, Pending)>,
    id: Attempt,
    pending: Pending,
    wire: Vec<u8>,
}
impl Handoff<'_> {
    /// Length-prefixed I2NP Garlic payload, without the outer header.
    pub fn bytes(&self) -> &[u8] {
        &self.wire
    }
    pub fn commit(self) -> Attempt {
        self.slot.insert((self.id, self.pending));
        self.id
    }
}

/// Full M19 Garlic header options. The budget includes the outer header.
pub struct Frame {
    pub id: MessageId,
    pub budget: usize,
}
#[must_use = "commit only after acceptance of the full I2NP frame"]
pub struct Framed<'a>(Handoff<'a>);
impl Framed<'_> {
    pub fn bytes(&self) -> &[u8] {
        &self.0.wire
    }
    pub fn commit(self) -> Attempt {
        self.0.commit()
    }
}

/// Active credentials and undrained timeout notifications share one bound.
pub struct Registry {
    active: BTreeMap<[u8; 8], (Attempt, Pending)>,
    expired: Vec<Attempt>,
    limit: usize,
    last: Option<Monotonic>,
    sequence: u64,
}
impl Registry {
    pub fn new(limit: usize) -> Result<Self, Error> {
        if !(1..=256).contains(&limit) {
            return Err(Error::Capacity);
        }
        Ok(Self {
            active: BTreeMap::new(),
            expired: Vec::new(),
            limit,
            last: None,
            sequence: 0,
        })
    }
    fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if self.last.is_some_and(|last| now < last) {
            return Err(Error::Time);
        }
        self.last = Some(now);
        self.active.retain(|_, (id, pending)| {
            if now >= pending.reply.until {
                self.expired.push(*id);
                false
            } else {
                true
            }
        });
        Ok(())
    }
    fn check_capacity(&mut self, now: Monotonic) -> Result<(), Error> {
        self.advance(now)?;
        if self.active.len() + self.expired.len() >= self.limit || self.sequence == u64::MAX {
            return Err(Error::Capacity);
        }
        Ok(())
    }
    /// Check capacity before generating keys. Hand off immediately; the
    /// deadline is fixed at preparation time, not extended by commit.
    pub fn prepare(
        &mut self,
        query: Query,
        lookup: Lookup<'_>,
        public: &X25519Public,
        wall: Timestamp,
        now: Monotonic,
        budget: usize,
    ) -> Result<Handoff<'_>, Error> {
        self.check_capacity(now)?;
        let (wire, pending) = query.seal(lookup, public, wall, now, budget)?;
        self.reserve(wire, pending, now)
    }
    /// Build a plain DatabaseLookup payload (no router garlic wrapper) for a
    /// tunneled query to a floodfill hash. The returned bytes replace only the
    /// I2NP body; the caller frames the DatabaseLookup message.
    pub fn prepare_plain(
        &mut self,
        query: Query,
        lookup: Lookup<'_>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Handoff<'_>, Error> {
        self.check_capacity(now)?;
        let (wire, pending) = query.prepare_plain(lookup, wall, now)?;
        self.reserve(wire.to_vec(), pending, now)
    }
    /// Use the query deadline for the outer message, rounded down to the
    /// same whole second as the embedded compact message.
    pub fn prepare_full(
        &mut self,
        query: Query,
        lookup: Lookup<'_>,
        public: &X25519Public,
        wall: Timestamp,
        now: Monotonic,
        frame: Frame,
    ) -> Result<Framed<'_>, Error> {
        let expires = Timestamp::from_millis(query.expires.seconds() * 1000);
        let budget = frame.budget.checked_sub(FULL_HEADER).ok_or(Error::Length)?;
        let mut handoff = self.prepare(query, lookup, public, wall, now, budget)?;
        handoff.wire = Message::new(Kind::Garlic, frame.id, expires, &handoff.wire)
            .and_then(|message| message.encode(Format::Full))
            .map_err(|_| Error::Length)?;
        Ok(Framed(handoff))
    }

    pub fn open_full(
        &mut self,
        bytes: &[u8],
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Completion, Error> {
        let message = Message::parse(Format::Full, bytes).map_err(|_| Error::Invalid)?;
        self.open(&message, wall, now)
    }
    /// Register an independently sealed query. Prefer prepare for queue handoff.
    pub fn register(&mut self, pending: Pending, now: Monotonic) -> Result<Attempt, Error> {
        self.check_capacity(now)?;
        Ok(self.reserve(Vec::new(), pending, now)?.commit())
    }
    fn reserve(
        &mut self,
        wire: Vec<u8>,
        mut pending: Pending,
        now: Monotonic,
    ) -> Result<Handoff<'_>, Error> {
        if pending.expire(now)? {
            return Err(if now >= pending.reply.until {
                Error::Time
            } else {
                Error::Replay
            });
        }
        let tag = pending.reply.key.as_ref().ok_or(Error::Replay)?.tag;
        let std::collections::btree_map::Entry::Vacant(slot) = self.active.entry(tag) else {
            return Err(Error::Collision);
        };
        self.sequence = self.sequence.checked_add(1).ok_or(Error::Capacity)?;
        let id = Attempt(self.sequence);
        Ok(Handoff {
            slot,
            id,
            pending,
            wire,
        })
    }
    /// Only authenticated replies return a local attempt ID. Unknown tags,
    /// invalid frames and failed authentication preserve all live attempts.
    pub fn open(
        &mut self,
        outer: &Message<'_>,
        wall: Timestamp,
        now: Monotonic,
    ) -> Result<Completion, Error> {
        self.advance(now)?;
        let (tag, _) = super::parts::<8>(outer, wall)?;
        let (id, pending) = self.active.get_mut(tag).ok_or(Error::Authentication)?;
        let answer = pending.open(outer, wall, now);
        if pending.reply.key.is_some() {
            return Err(answer.err().unwrap_or(Error::Invalid));
        }
        let attempt = *id;
        self.active.remove(tag);
        Ok(Completion { attempt, answer })
    }
    pub fn cancel(&mut self, attempt: Attempt) -> bool {
        let before = self.active.len();
        self.active.retain(|_, (id, _)| *id != attempt);
        self.active.len() != before
    }
    /// Drive on idle registries too. Each timed-out ID is returned once.
    pub fn expire(&mut self, now: Monotonic) -> Result<Vec<Attempt>, Error> {
        self.advance(now)?;
        Ok(std::mem::take(&mut self.expired))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Pending {
        let now = Monotonic::from_micros(0);
        let until = Monotonic::from_micros(10);
        Pending {
            query: Query {
                peer: RouterHash::from_bytes([1; 32]),
                id: MessageId::new(1),
                expires: Timestamp::from_millis(1000),
                until,
                network: 2,
                max_age: Duration::ZERO,
                future_skew: Duration::ZERO,
            },
            target: Hash32::filled(2),
            lease_set: false,
            reply: ReplyKey::new(Zeroizing::new([3; 32]), [4; 8])
                .unwrap()
                .expect(now, until)
                .unwrap(),
        }
    }
    #[test]
    fn collision_preserves_original_and_timeout_backpressure_is_bounded() {
        let mut registry = Registry::new(2).unwrap();
        let now = Monotonic::from_micros(0);
        let first = registry.register(fixture(), now).unwrap();
        assert_eq!(registry.register(fixture(), now), Err(Error::Collision));
        let mut second = fixture();
        second.reply.key.as_mut().unwrap().tag = [5; 8];
        let other = registry.register(second, now).unwrap();
        let end = Monotonic::from_micros(10);
        assert_eq!(registry.register(fixture(), end), Err(Error::Capacity));
        assert_eq!(registry.expire(end).unwrap(), [first, other]);
        assert_eq!(registry.register(fixture(), end), Err(Error::Time));
    }
}
