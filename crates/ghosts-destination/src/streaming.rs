//! M39 I2P streaming packet codec and bounded connection state machine.
//! Offline: no sockets/tunnel transport; ordered delivery, ACK/NACK,
//! windowing, retransmission bounds and close/reset are implemented.
use std::collections::BTreeMap;

pub const FLAG_SYN: u16 = 0x0001;
pub const FLAG_CLOSE: u16 = 0x0002;
pub const FLAG_RESET: u16 = 0x0004;
pub const FLAG_SIGNATURE_INCLUDED: u16 = 0x0008;
pub const FLAG_SIGNATURE_REQUESTED: u16 = 0x0010;
pub const FLAG_FROM_INCLUDED: u16 = 0x0020;
pub const FLAG_DELAY_REQUESTED: u16 = 0x0040;
pub const FLAG_MAX_PACKET_SIZE: u16 = 0x0080;
pub const FLAG_PROFILE_INTERACTIVE: u16 = 0x0100;
pub const FLAG_ECHO: u16 = 0x0200;
pub const FLAG_NO_ACK: u16 = 0x0400;
pub const MAX_PACKET_SIZE: usize = 3072;
pub const MTU: usize = 1730;
pub const MIN_WINDOW: u32 = 3;
pub const MAX_WINDOW: u32 = 512;
pub const INITIAL_WINDOW: u32 = 10;
pub const MAX_NACKS: usize = 256;
pub const MAX_OUT_OF_ORDER: usize = 256;
pub const MAX_RESENDS: u8 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Length,
    Flags,
    NackCount,
    OptionSize,
    State,
    Window,
    OutOfOrder,
    Closed,
    Unsupported,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "streaming: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub send_stream: u32,
    pub receive_stream: u32,
    pub seqn: u32,
    pub ack_through: u32,
    pub nacks: Vec<u32>,
    pub resend_delay: u8,
    pub flags: u16,
    pub options: Vec<u8>,
    pub payload: Vec<u8>,
}
impl Packet {
    pub fn encode(&self, mtu: usize) -> Result<Vec<u8>, Error> {
        if self.nacks.len() > MAX_NACKS {
            return Err(Error::NackCount);
        }
        if self.options.len() > u16::MAX as usize {
            return Err(Error::OptionSize);
        }
        let total = 22 + self.nacks.len() * 4 + self.options.len() + self.payload.len();
        if total > MAX_PACKET_SIZE || total > mtu.max(22) {
            return Err(Error::Length);
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.send_stream.to_be_bytes());
        out.extend_from_slice(&self.receive_stream.to_be_bytes());
        out.extend_from_slice(&self.seqn.to_be_bytes());
        out.extend_from_slice(&self.ack_through.to_be_bytes());
        out.push(self.nacks.len() as u8);
        for nack in &self.nacks {
            out.extend_from_slice(&nack.to_be_bytes());
        }
        out.push(self.resend_delay);
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&(self.options.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.options);
        out.extend_from_slice(&self.payload);
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() < 22 || bytes.len() > MAX_PACKET_SIZE {
            return Err(Error::Length);
        }
        let send_stream = u32::from_be_bytes(bytes[0..4].try_into().expect("4"));
        let receive_stream = u32::from_be_bytes(bytes[4..8].try_into().expect("4"));
        let seqn = u32::from_be_bytes(bytes[8..12].try_into().expect("4"));
        let ack_through = u32::from_be_bytes(bytes[12..16].try_into().expect("4"));
        let nack_count = usize::from(bytes[16]);
        if nack_count > MAX_NACKS {
            return Err(Error::NackCount);
        }
        let mut offset: usize = 17;
        let nacks_end = offset.checked_add(nack_count * 4).ok_or(Error::Length)?;
        if bytes.len() < nacks_end + 5 {
            return Err(Error::Length);
        }
        let mut nacks = Vec::with_capacity(nack_count);
        for chunk in bytes[offset..nacks_end].as_chunks::<4>().0 {
            nacks.push(u32::from_be_bytes(*chunk));
        }
        offset = nacks_end;
        let resend_delay = bytes[offset];
        let flags = u16::from_be_bytes([bytes[offset + 1], bytes[offset + 2]]);
        let options_len = usize::from(u16::from_be_bytes([bytes[offset + 3], bytes[offset + 4]]));
        offset += 5;
        let options_end = offset.checked_add(options_len).ok_or(Error::OptionSize)?;
        if options_end > bytes.len() {
            return Err(Error::OptionSize);
        }
        Ok(Self {
            send_stream,
            receive_stream,
            seqn,
            ack_through,
            nacks,
            resend_delay,
            flags,
            options: bytes[offset..options_end].to_vec(),
            payload: bytes[options_end..].to_vec(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    New,
    SynSent,
    SynReceived,
    Established,
    Closed,
}
pub struct Connection {
    pub local_id: u32,
    pub remote_id: u32,
    pub state: State,
    pub window: u32,
    next_seq: u32,
    recv_next: u32,
    ack_through: u32,
    out_of_order: BTreeMap<u32, (Vec<u8>, bool)>,
    unacked: Vec<(u32, Vec<u8>, u8)>,
    resend_now: bool,
    received: Vec<u8>,
    interactive: bool,
    max_resends: u8,
}
impl Connection {
    pub fn new(local_id: u32) -> Self {
        Self::new_with_options(local_id, INITIAL_WINDOW, false)
    }
    /// Build a connection with a bounded sender window and optional
    /// interactive profile advertisement for the initial SYN.
    pub fn new_with_options(local_id: u32, window: u32, interactive: bool) -> Self {
        Self::new_with_policy(local_id, window, interactive, MAX_RESENDS)
    }
    /// Build a connection with explicit configurable resend budget
    /// (`i2p.streaming.maxResends`).
    pub fn new_with_policy(local_id: u32, window: u32, interactive: bool, max_resends: u8) -> Self {
        Self {
            local_id,
            remote_id: 0,
            state: State::New,
            window: window.clamp(MIN_WINDOW, MAX_WINDOW),
            next_seq: 0,
            recv_next: 0,
            ack_through: 0,
            out_of_order: BTreeMap::new(),
            unacked: Vec::new(),
            resend_now: false,
            received: Vec::new(),
            interactive,
            max_resends: max_resends.clamp(1, MAX_RESENDS),
        }
    }
    /// Rebuild the initial SYN-ACK for a duplicate SYN without consuming
    /// sequence space. Only valid after an incoming SYN was accepted.
    pub fn syn_ack(&self) -> Option<Packet> {
        if self.remote_id == 0 || matches!(self.state, State::New | State::SynSent) {
            return None;
        }
        Some(Packet {
            send_stream: self.remote_id,
            receive_stream: self.local_id,
            seqn: 0,
            ack_through: 0,
            nacks: Vec::new(),
            resend_delay: 0,
            flags: FLAG_SYN
                | if self.interactive {
                    FLAG_PROFILE_INTERACTIVE
                } else {
                    0
                },
            options: Vec::new(),
            payload: Vec::new(),
        })
    }
    pub fn connect(&mut self) -> Result<Packet, Error> {
        if self.state != State::New {
            return Err(Error::State);
        }
        self.state = State::SynSent;
        let seqn = self.next_seq;
        self.next_seq = self.next_seq.checked_add(1).ok_or(Error::Window)?;
        Ok(Packet {
            send_stream: 0,
            receive_stream: self.local_id,
            seqn,
            ack_through: self.ack_through,
            nacks: Vec::new(),
            resend_delay: 0,
            flags: FLAG_SYN
                | if self.interactive {
                    FLAG_PROFILE_INTERACTIVE
                } else {
                    0
                },
            options: Vec::new(),
            payload: Vec::new(),
        })
    }
    pub fn write(&mut self, payload: &[u8]) -> Result<Vec<Packet>, Error> {
        if self.state != State::Established {
            return Err(Error::State);
        }
        let mut packets = Vec::new();
        let mut offset = 0;
        while offset < payload.len() || (payload.is_empty() && packets.is_empty()) {
            let room = MTU - 22;
            let end = (offset + room).min(payload.len());
            let chunk = payload[offset..end].to_vec();
            if self.unacked.len() >= self.window as usize {
                return Err(Error::Window);
            }
            let seq = self.next_seq;
            self.next_seq = self.next_seq.checked_add(1).ok_or(Error::Window)?;
            self.unacked.push((seq, chunk.clone(), 0));
            packets.push(Packet {
                send_stream: self.remote_id,
                receive_stream: self.local_id,
                seqn: seq,
                ack_through: self.ack_through,
                nacks: Vec::new(),
                resend_delay: 0,
                flags: 0,
                options: Vec::new(),
                payload: chunk,
            });
            offset = end;
            if offset >= payload.len() {
                break;
            }
        }
        Ok(packets)
    }
    /// Receive one packet; returns a reply packet when handshake/ACK/control
    /// handling requires one. Data payloads are delivered in sequence order.
    pub fn receive(&mut self, packet: Packet) -> Result<(Vec<u8>, Option<Packet>), Error> {
        if self.state == State::Closed && packet.flags & FLAG_RESET == 0 {
            if packet.flags & FLAG_CLOSE != 0 && packet.flags & FLAG_NO_ACK == 0 {
                return Ok((Vec::new(), Some(self.ack_packet())));
            }
            return Err(Error::Closed);
        }
        if packet.flags & FLAG_RESET != 0 {
            self.state = State::Closed;
            self.unacked.clear();
            return Ok((Vec::new(), None));
        }
        if packet.flags & FLAG_SYN != 0 {
            if self.state == State::New {
                if packet.send_stream != 0 || packet.receive_stream == 0 {
                    return Err(Error::State);
                }
                self.remote_id = packet.receive_stream;
                self.recv_next = packet.seqn.saturating_add(1);
                self.ack_through = packet.seqn;
                self.state = State::SynReceived;
                let reply = self.control_packet(FLAG_SYN);
                self.next_seq = self.next_seq.checked_add(1).ok_or(Error::Window)?;
                return Ok((packet.payload, Some(reply)));
            }
            if self.state == State::SynSent && packet.send_stream == self.local_id {
                self.remote_id = packet.receive_stream;
                self.recv_next = packet.seqn.saturating_add(1);
                self.ack_through = packet.seqn;
                self.state = State::Established;
                return Ok((Vec::new(), Some(self.ack_packet())));
            }
        }
        if self.state == State::SynReceived && packet.send_stream == self.local_id {
            self.state = State::Established;
        }
        if self.state != State::Established {
            return Err(Error::State);
        }
        // ACK processing removes acknowledged unacked packets. NO_ACK packets
        // (such as an initial SYN) must not alter the sender's acknowledged set.
        if packet.flags & FLAG_NO_ACK == 0 && packet.ack_through < self.next_seq {
            let nacked = self
                .unacked
                .iter()
                .any(|(seq, _, _)| *seq <= packet.ack_through && packet.nacks.contains(seq));
            self.unacked
                .retain(|(seq, _, _)| *seq > packet.ack_through || packet.nacks.contains(seq));
            if nacked {
                self.resend_now = true;
            }
        }
        let had_payload = !packet.payload.is_empty();
        let close = packet.flags & FLAG_CLOSE != 0;
        // Sequence number zero is a plain ACK (or a SYNACK retransmission),
        // never a data sequence number. It must not consume the peer's stream
        // sequence space.
        if packet.seqn == 0 {
            let reply = (packet.flags & FLAG_SYN != 0).then(|| self.ack_packet());
            return Ok((Vec::new(), reply));
        }
        let payload = if packet.seqn < self.recv_next {
            // Duplicate packet: re-ACK the current contiguous/highest state.
            Vec::new()
        } else if packet.seqn == self.recv_next {
            let mut data = packet.payload;
            let mut close_now = close;
            self.recv_next = self.recv_next.checked_add(1).ok_or(Error::Window)?;
            while let Some((next, next_close)) = self.out_of_order.remove(&self.recv_next) {
                data.extend_from_slice(&next);
                if next_close {
                    close_now = true;
                }
                self.recv_next = self.recv_next.checked_add(1).ok_or(Error::Window)?;
            }
            self.ack_through = self.recv_next.saturating_sub(1);
            if let Some((&highest, _)) = self.out_of_order.last_key_value()
                && highest > self.ack_through
            {
                self.ack_through = highest;
            }
            if close_now {
                self.state = State::Closed;
            }
            data
        } else {
            if (had_payload || close) && self.out_of_order.len() < MAX_OUT_OF_ORDER {
                self.out_of_order
                    .entry(packet.seqn)
                    .or_insert((packet.payload, close));
                if packet.seqn > self.ack_through {
                    self.ack_through = packet.seqn;
                }
            }
            Vec::new()
        };
        self.received.extend_from_slice(&payload);
        // Never answer a pure ACK with another ACK; that would loop forever.
        let reply = if packet.flags & FLAG_NO_ACK == 0
            && (had_payload || close || !self.out_of_order.is_empty())
        {
            Some(self.ack_packet())
        } else {
            None
        };
        Ok((payload, reply))
    }
    fn missing_nacks(&self) -> Vec<u32> {
        let mut nacks = Vec::new();
        let mut next = self.recv_next;
        for &seqn in self.out_of_order.keys() {
            if seqn < next {
                continue;
            }
            while next < seqn {
                if nacks.len() >= MAX_NACKS {
                    return nacks;
                }
                nacks.push(next);
                next += 1;
            }
            next = seqn.saturating_add(1);
        }
        nacks
    }
    fn ack_packet(&self) -> Packet {
        Packet {
            send_stream: self.remote_id,
            receive_stream: self.local_id,
            seqn: 0,
            ack_through: self.ack_through,
            nacks: self.missing_nacks(),
            resend_delay: 0,
            flags: 0,
            options: Vec::new(),
            payload: Vec::new(),
        }
    }
    fn control_packet(&self, flags: u16) -> Packet {
        Packet {
            send_stream: self.remote_id,
            receive_stream: self.local_id,
            seqn: self.next_seq,
            ack_through: self.ack_through,
            nacks: Vec::new(),
            resend_delay: 0,
            flags: flags
                | if self.interactive && flags & FLAG_SYN != 0 {
                    FLAG_PROFILE_INTERACTIVE
                } else {
                    0
                },
            options: Vec::new(),
            payload: Vec::new(),
        }
    }
    pub fn close(&mut self) -> Result<Packet, Error> {
        if self.state != State::Established {
            return Err(Error::State);
        }
        self.state = State::Closed;
        let packet = self.control_packet(FLAG_CLOSE);
        self.next_seq = self.next_seq.checked_add(1).ok_or(Error::Window)?;
        Ok(packet)
    }
    pub fn reset(&mut self) -> Packet {
        self.state = State::Closed;
        self.unacked.clear();
        self.control_packet(FLAG_RESET)
    }
    /// Return and clear any fast-retransmit request signalled by a NACK.
    pub fn take_resend_request(&mut self) -> bool {
        std::mem::take(&mut self.resend_now)
    }
    /// Retransmit oldest unacked packet with bounded attempts.
    pub fn resend(&mut self) -> Result<Option<Packet>, Error> {
        if self.state != State::Established {
            return Ok(None);
        }
        let Some((seq, payload, attempts)) = self.unacked.first_mut() else {
            return Ok(None);
        };
        if *attempts >= self.max_resends {
            self.state = State::Closed;
            return Err(Error::Closed);
        }
        *attempts += 1;
        let seqn = *seq;
        let payload = payload.clone();
        let nacks = self.missing_nacks();
        Ok(Some(Packet {
            send_stream: self.remote_id,
            receive_stream: self.local_id,
            seqn,
            ack_through: self.ack_through,
            nacks,
            resend_delay: 0,
            flags: 0,
            options: Vec::new(),
            payload,
        }))
    }
    pub fn received(&self) -> &[u8] {
        &self.received
    }
    /// Drain bytes delivered in sequence order.
    pub fn take_received(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.received)
    }
    pub fn unacked(&self) -> usize {
        self.unacked.len()
    }
}
