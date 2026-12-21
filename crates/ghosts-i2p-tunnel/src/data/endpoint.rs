//! One bounded endpoint per tunnel. No forwarding or automatic dispatch.
use super::{Delivery, Fragment};
use crate::Error;
use ghosts_i2p_core::{
    time::{Deadline, Monotonic, Timestamp},
    wire::MessageId,
};
use ghosts_i2p_protocol::i2np::{Format, MAX_MESSAGE, Message, TimeStatus, time_status};
use std::{collections::BTreeMap, time::Duration};
use zeroize::Zeroizing;

pub struct Complete {
    pub delivery: Delivery,
    bytes: Zeroizing<Vec<u8>>,
}
impl Complete {
    pub fn message(&self) -> Message<'_> {
        Message::parse(Format::Full, &self.bytes).expect("validated immutable frame")
    }
}
struct Partial {
    deadline: Deadline,
    delivery: Option<Delivery>,
    parts: BTreeMap<u8, Zeroizing<Vec<u8>>>,
    last: Option<u8>,
    size: usize,
}
pub struct Endpoint {
    clock: Monotonic,
    capacity: usize,
    limit: usize,
    used: usize,
    active: BTreeMap<MessageId, Partial>,
    seen: BTreeMap<MessageId, Deadline>,
}
impl Endpoint {
    pub fn new(capacity: usize, limit: usize) -> Result<Self, Error> {
        if !(1..=256).contains(&capacity) || !(16..=256 * MAX_MESSAGE).contains(&limit) {
            return Err(Error::Capacity);
        }
        Ok(Self {
            clock: Monotonic::from_micros(0),
            capacity,
            limit,
            used: 0,
            active: BTreeMap::new(),
            seen: BTreeMap::new(),
        })
    }
    pub fn buffered(&self) -> usize {
        self.used
    }
    pub fn clean(&mut self, now: Monotonic) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::Time);
        }
        if now == self.clock {
            return Ok(());
        }
        self.clock = now;
        self.active.retain(|_, a| {
            if a.deadline.expired(now) {
                self.used -= a.size;
                false
            } else {
                true
            }
        });
        self.seen.retain(|_, d| !d.expired(now));
        Ok(())
    }
    pub fn push(
        &mut self,
        f: Fragment<'_>,
        now: Monotonic,
        wall: Timestamp,
    ) -> Result<Option<Complete>, Error> {
        self.clean(now)?;
        let Some(id) = f.id else {
            return self
                .complete(
                    None,
                    f.delivery.ok_or(Error::Route)?,
                    Zeroizing::new(f.body.to_vec()),
                    wall,
                )
                .map(Some);
        };
        if self.seen.contains_key(&id) {
            return Err(Error::Replay);
        }
        if let Some(a) = self.active.get(&id) {
            if let Some(part) = a.parts.get(&f.number) {
                return if part.as_slice() == f.body
                    && (a.last == Some(f.number)) == f.last
                    && (f.number != 0 || a.delivery == f.delivery)
                {
                    Ok(None)
                } else {
                    Err(Error::Conflict)
                };
            }
            if a.last.is_some_and(|n| f.last || f.number > n)
                || (f.last && a.parts.keys().any(|&n| n > f.number))
            {
                return Err(Error::Conflict);
            }
            if a.size + f.body.len() > MAX_MESSAGE {
                return Err(Error::Length);
            }
        } else if self.active.len() >= self.capacity {
            return Err(Error::Capacity);
        }
        if self.used + f.body.len() > self.limit {
            return Err(Error::Capacity);
        }
        let deadline = Deadline::after(now, Duration::from_secs(30)).map_err(|_| Error::Time)?;
        let a = self.active.entry(id).or_insert_with(|| Partial {
            deadline,
            delivery: None,
            parts: BTreeMap::new(),
            last: None,
            size: 0,
        });
        if f.number == 0 {
            a.delivery = f.delivery;
        }
        if f.last {
            a.last = Some(f.number);
        }
        a.parts.insert(f.number, Zeroizing::new(f.body.to_vec()));
        a.size += f.body.len();
        self.used += f.body.len();
        if !a.last.is_some_and(|n| usize::from(n) + 1 == a.parts.len()) {
            return Ok(None);
        }
        let a = self.active.remove(&id).expect("completed");
        self.used -= a.size;
        let mut bytes = Zeroizing::new(Vec::with_capacity(a.size));
        for part in a.parts.into_values() {
            bytes.extend_from_slice(&part);
        }
        self.complete(Some(id), a.delivery.ok_or(Error::Route)?, bytes, wall)
            .map(Some)
    }
    fn complete(
        &mut self,
        expected: Option<MessageId>,
        delivery: Delivery,
        bytes: Zeroizing<Vec<u8>>,
        wall: Timestamp,
    ) -> Result<Complete, Error> {
        let msg = Message::parse(Format::Full, &bytes).map_err(|_| Error::Message)?;
        if expected.is_some_and(|id| id != msg.id()) || self.active.contains_key(&msg.id()) {
            return Err(Error::Conflict);
        }
        if time_status(msg.expires(), wall) != TimeStatus::Valid {
            return Err(Error::Time);
        }
        if self.seen.contains_key(&msg.id()) {
            return Err(Error::Replay);
        }
        if self.seen.len() >= 4096 {
            return Err(Error::Capacity);
        }
        self.seen.insert(
            msg.id(),
            Deadline::after(self.clock, Duration::from_secs(180)).map_err(|_| Error::Time)?,
        );
        Ok(Complete { delivery, bytes })
    }
}
