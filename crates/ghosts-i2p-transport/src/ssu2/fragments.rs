//! Session-local SSU2 reassembly. A fresh instance is required per peer/session.
use super::packet::{Error, MAX_BODY};
use ghosts_i2p_core::{
    time::{Deadline, Monotonic, Timestamp},
    wire::MessageId,
};
use ghosts_i2p_protocol::i2np::{Format, MAX_PAYLOAD, Message, TimeStatus, time_status};
use std::{collections::BTreeMap, time::Duration};
use zeroize::Zeroizing;

const MAX_PARTS: u8 = 64;
const MAX_MESSAGE: usize = MAX_PAYLOAD + 9;
pub type Buffer = Zeroizing<Vec<u8>>;

fn block(kind: u8, n: usize) -> Buffer {
    let mut buf = Zeroizing::new(Vec::with_capacity(n + 3));
    buf.push(kind);
    buf.extend_from_slice(&(n as u16).to_be_bytes());
    buf
}

/// Produce complete I2NP blocks or numbered fragments. The caller appends
/// padding when a small final block would not meet the packet minimum.
pub fn fragment(message: &Message<'_>, limit: usize) -> Result<Vec<Buffer>, Error> {
    if !(12..=MAX_BODY).contains(&limit) {
        return Err(Error::Length);
    }
    let msg = Zeroizing::new(
        message
            .encode(Format::Transport)
            .map_err(|_| Error::InvalidMessage)?,
    );
    if msg.len() + 3 <= limit {
        let mut out = block(3, msg.len());
        out.extend_from_slice(&msg);
        return Ok(vec![out]);
    }
    let (first, rest) = msg.split_at(limit - 3);
    let count = rest.len().div_ceil(limit - 8);
    if count >= usize::from(MAX_PARTS) {
        return Err(Error::Length);
    }
    let mut out = Vec::with_capacity(count + 1);
    let mut head = block(4, first.len());
    head.extend_from_slice(first);
    out.push(head);
    for (i, data) in rest.chunks(limit - 8).enumerate() {
        let mut tail = block(5, data.len() + 5);
        tail.push(((i + 1) as u8) << 1 | u8::from(i + 1 == count));
        tail.extend_from_slice(&msg[1..5]);
        tail.extend_from_slice(data);
        out.push(tail);
    }
    Ok(out)
}

struct Assembly {
    due: Deadline,
    parts: BTreeMap<u8, Buffer>,
    last: Option<u8>,
    size: usize,
}

pub struct Reassembly {
    capacity: usize,
    byte_limit: usize,
    used: usize,
    clock: Monotonic,
    active: BTreeMap<MessageId, Assembly>,
    delivered: BTreeMap<MessageId, Deadline>,
}
impl Reassembly {
    pub fn new(capacity: usize, byte_limit: usize) -> Result<Self, Error> {
        if !(1..=256).contains(&capacity) || !(9..=256 * MAX_MESSAGE).contains(&byte_limit) {
            return Err(Error::Capacity);
        }
        Ok(Self {
            capacity,
            byte_limit,
            used: 0,
            clock: Monotonic::from_micros(0),
            active: BTreeMap::new(),
            delivered: BTreeMap::new(),
        })
    }
    pub fn buffered_bytes(&self) -> usize {
        self.used
    }
    pub fn clean(&mut self, now: Monotonic) -> Result<(), Error> {
        if now < self.clock {
            return Err(Error::Clock);
        }
        self.clock = now;
        self.active.retain(|_, a| {
            if a.due.expired(now) {
                self.used -= a.size;
                false
            } else {
                true
            }
        });
        self.delivered.retain(|_, end| !end.expired(now));
        Ok(())
    }

    /// Accept one authenticated block body. Exact repeats are idempotent while
    /// incomplete. A contradictory repeat never overwrites previously held data.
    pub fn push(
        &mut self,
        kind: u8,
        body: &[u8],
        now: Monotonic,
        wall: Timestamp,
    ) -> Result<Option<Buffer>, Error> {
        self.clean(now)?;
        if body.len() > MAX_BODY - 3 {
            return Err(Error::Length);
        }
        let (number, last, bytes) = match kind {
            3 | 4 if body.len() >= 9 => (0, kind == 3, body),
            5 if body.len() > 5 && (1..MAX_PARTS).contains(&(body[0] >> 1)) => {
                (body[0] >> 1, body[0] & 1 != 0, &body[5..])
            }
            _ => return Err(Error::Fragment),
        };
        let id = MessageId::new(u32::from_be_bytes(
            body[1..5].try_into().expect("checked ID"),
        ));
        if self.delivered.contains_key(&id) {
            return Err(Error::Replay);
        }
        if number == 0 {
            let first =
                Message::parse(Format::Transport, bytes).map_err(|_| Error::InvalidMessage)?;
            check_time(&first, wall)?;
        }
        let prior = self.active.get(&id);
        if let Some(a) = prior {
            if let Some(old) = a.parts.get(&number) {
                return if old.as_slice() == bytes && (a.last == Some(number)) == last {
                    Ok(None)
                } else {
                    Err(Error::Conflict)
                };
            }
            if a.last.is_some_and(|n| number > n || last)
                || (last && a.parts.keys().any(|&n| n > number))
            {
                return Err(Error::Conflict);
            }
            if a.size + bytes.len() > MAX_MESSAGE {
                return Err(Error::Length);
            }
        } else if self.active.len() >= self.capacity {
            return Err(Error::Capacity);
        }
        if self.used + bytes.len() > self.byte_limit || self.delivered.len() >= 4096 {
            return Err(Error::Capacity);
        }
        let due = Deadline::after(now, Duration::from_secs(30)).map_err(|_| Error::Clock)?;
        let a = self.active.entry(id).or_insert_with(|| Assembly {
            due,
            parts: BTreeMap::new(),
            last: None,
            size: 0,
        });
        if last {
            a.last = Some(number);
        }
        a.parts.insert(number, Zeroizing::new(bytes.to_vec()));
        a.size += bytes.len();
        self.used += bytes.len();
        if !a.last.is_some_and(|n| usize::from(n) + 1 == a.parts.len()) {
            return Ok(None);
        }
        let a = self.active.remove(&id).expect("complete assembly");
        self.used -= a.size;
        let mut out = Zeroizing::new(Vec::with_capacity(a.size));
        for bytes in a.parts.into_values() {
            out.extend_from_slice(&bytes);
        }
        let message = Message::parse(Format::Transport, &out).map_err(|_| Error::InvalidMessage)?;
        check_time(&message, wall)?;
        self.delivered.insert(
            id,
            Deadline::after(now, Duration::from_secs(180)).map_err(|_| Error::Clock)?,
        );
        Ok(Some(out))
    }
}
fn check_time(message: &Message<'_>, wall: Timestamp) -> Result<(), Error> {
    if time_status(message.expires(), wall) != TimeStatus::Valid {
        return Err(Error::Expired);
    }
    Ok(())
}
