//! Single-session SSU2 send window. Retain bounded plaintext, never replay
//! encrypted bytes or reuse a packet number. ACK input must be authenticated.
use super::{
    packet::{Error, MAX_BODY, Sender},
    reliable::parse_ack,
};
use ghosts_i2p_core::time::Monotonic;
use std::collections::BTreeMap;
use zeroize::Zeroizing;
const INITIAL_WINDOW: usize = 16;
const MAX_WINDOW: usize = 256;
const MAX_RETRIES: u8 = 5;
const INITIAL_RTO: u64 = 540_000;

struct Pending {
    body: Zeroizing<Vec<u8>>,
    sent: Monotonic,
    retries: u8,
}

pub struct Window {
    tx: Sender,
    pending: BTreeMap<u32, Pending>,
    clock: Monotonic,
    max_body: usize,
    limit: usize,
    rto: u64,
    smoothed: Option<u64>,
    last_cut: Option<Monotonic>,
    closed: bool,
}

impl Window {
    /// Payload budget is after IP/UDP, SSU2 header and AEAD tag.
    pub fn new(tx: Sender, max_body: usize) -> Result<Self, Error> {
        if !(8..=MAX_BODY).contains(&max_body) {
            return Err(Error::Length);
        }
        Ok(Self {
            tx,
            pending: BTreeMap::new(),
            clock: Monotonic::from_micros(0),
            max_body,
            limit: INITIAL_WINDOW,
            rto: INITIAL_RTO,
            smoothed: None,
            last_cut: None,
            closed: false,
        })
    }
    pub fn outstanding(&self) -> usize {
        self.pending.len()
    }
    pub fn limit(&self) -> usize {
        self.limit
    }
    pub fn timeout_micros(&self) -> u64 {
        self.rto
    }
    fn advance(&mut self, now: Monotonic) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if now < self.clock {
            return Err(Error::Clock);
        }
        self.clock = now;
        Ok(())
    }
    pub fn send(&mut self, body: &[u8], now: Monotonic) -> Result<Vec<u8>, Error> {
        self.advance(now)?;
        if self.pending.len() >= self.limit {
            return Err(Error::Capacity);
        }
        if !(8..=self.max_body).contains(&body.len()) {
            return Err(Error::Length);
        }
        let n = self.tx.next_number().ok_or(Error::Exhausted)?;
        let packet = self.tx.seal(body, false)?;
        self.pending.insert(
            n,
            Pending {
                body: Zeroizing::new(body.to_vec()),
                sent: now,
                retries: 0,
            },
        );
        Ok(packet)
    }

    /// Seal a control packet (for example an ACK-only block) without adding
    /// it to the retransmission window. Packet numbers are still consumed.
    pub fn send_control(&mut self, body: &[u8], now: Monotonic) -> Result<Vec<u8>, Error> {
        self.advance(now)?;
        if !(8..=self.max_body).contains(&body.len()) {
            return Err(Error::Length);
        }
        let _ = self.tx.next_number().ok_or(Error::Exhausted)?;
        self.tx.seal(body, false)
    }

    /// Decode the entire range set before touching credits. Only a newly
    /// acknowledged highest packet, never a retry, contributes an RTT sample.
    pub fn acknowledge(&mut self, ack: &[u8], now: Monotonic) -> Result<usize, Error> {
        self.advance(now)?;
        let numbers = parse_ack(ack)?;
        let top = *numbers.last().ok_or(Error::InvalidAck)?;
        if self.tx.next_number().is_some_and(|next| top >= next) {
            return Err(Error::InvalidAck);
        }
        let mut removed = 0;
        for n in numbers {
            if let Some(p) = self.pending.remove(&n) {
                removed += 1;
                if n == top && p.retries == 0 {
                    let sample = (now.micros() - p.sent.micros()).min(2_500_000);
                    let rtt = self.smoothed.map_or(sample, |old| (7 * old + sample) / 8);
                    self.smoothed = Some(rtt);
                    self.rto = (rtt * 18 / 10).clamp(100_000, 2_500_000);
                }
            }
        }
        self.limit = (self.limit + removed).min(MAX_WINDOW);
        Ok(removed)
    }

    /// At most one datagram per turn. Loss reduces the congestion window once
    /// per RTO; a permanently unresponsive peer cannot pin pending messages.
    pub fn retry(&mut self, now: Monotonic) -> Result<Option<Vec<u8>>, Error> {
        self.advance(now)?;
        let Some((&old, p)) = self
            .pending
            .iter()
            .find(|(_, p)| now.micros() - p.sent.micros() >= (u64::from(p.retries) + 1) * self.rto)
        else {
            return Ok(None);
        };
        if p.retries >= MAX_RETRIES {
            self.shutdown();
            return Err(Error::Timeout);
        }
        let Some(number) = self.tx.next_number() else {
            self.shutdown();
            return Err(Error::Exhausted);
        };
        let packet = self.tx.seal(&p.body, p.retries >= 2)?;
        let mut entry = self.pending.remove(&old).expect("outstanding packet");
        entry.sent = now;
        entry.retries += 1;
        self.pending.insert(number, entry);
        if self
            .last_cut
            .is_none_or(|t| now.micros() - t.micros() >= self.rto)
        {
            self.limit = (self.limit / 2).max(INITIAL_WINDOW);
            self.last_cut = Some(now);
        }
        Ok(Some(packet))
    }

    pub fn shutdown(&mut self) {
        self.pending.clear();
        self.closed = true;
    }
}
