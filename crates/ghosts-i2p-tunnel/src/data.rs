//! Tunnel gateway and endpoint cell codec. A checksum detects damaged
//! framing; it does not authenticate a sender or authorize delivery.
use crate::{Error, build::Established, config::Target, crypto::Cell};
use ghosts_i2p_core::{
    time::Monotonic,
    wire::{ByteCursor, MessageId, RouterHash, TruncatedInput, TunnelId},
};
use ghosts_i2p_crypto::{modern::rng::fill_random, symmetric::hash::sha256_parts};
use ghosts_i2p_protocol::i2np::{Format, Message, tunnel_data};
use zeroize::Zeroizing;
pub mod endpoint;

const SPACE: usize = 1003;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    Local,
    Tunnel(Target),
    Router(RouterHash),
}
impl Delivery {
    fn valid(self) -> bool {
        match self {
            Self::Local => true,
            Self::Tunnel(t) => t.valid(),
            Self::Router(r) => r.as_bytes() != &[0; 32],
        }
    }
}
pub struct Packed(Zeroizing<Cell>);
impl Packed {
    pub fn cell(&self) -> &Cell {
        &self.0
    }
    /// Consume the fresh IV, layer the cell and prepend the first tunnel ID.
    pub fn prepare(
        mut self,
        path: &mut Established,
        now: Monotonic,
    ) -> Result<(RouterHash, [u8; 1028]), Error> {
        let first = path.prepare(&mut self.0, now)?;
        Ok((
            first.router,
            tunnel_data(first.tunnel, &self.0).map_err(|_| Error::Route)?,
        ))
    }
}
fn wrap(fragment: &[u8]) -> Result<Packed, Error> {
    if fragment.is_empty() || fragment.len() > SPACE {
        return Err(Error::Length);
    }
    let mut cell = Zeroizing::new([0; 1024]);
    fill_random(&mut cell[..16]).map_err(|_| Error::Entropy)?;
    let digest = sha256_parts(&[fragment, &cell[..16]]);
    cell[16..20].copy_from_slice(&digest[..4]);
    let offset = 1024 - fragment.len();
    let padding = &mut cell[20..offset - 1];
    // Bounded rejection sampling avoids introducing a biased padding byte.
    fill_random(padding).map_err(|_| Error::Entropy)?;
    for _ in 0..8 {
        for b in padding.iter_mut().filter(|b| **b == 0) {
            fill_random(std::slice::from_mut(b)).map_err(|_| Error::Entropy)?;
        }
        if !padding.contains(&0) {
            break;
        }
    }
    if padding.contains(&0) {
        return Err(Error::Entropy);
    }
    cell[offset..].copy_from_slice(fragment);
    Ok(Packed(cell))
}

fn instruction(delivery: Delivery) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !delivery.valid() {
        return Err(Error::Route);
    }
    let mut head = Zeroizing::new(Vec::with_capacity(37));
    match delivery {
        Delivery::Local => head.push(0),
        Delivery::Router(r) => {
            head.push(0x40);
            head.extend_from_slice(r.as_bytes());
        }
        Delivery::Tunnel(t) => {
            head.push(0x20);
            head.extend_from_slice(&t.tunnel.value().to_be_bytes());
            head.extend_from_slice(t.router.as_bytes());
        }
    }
    Ok(head)
}

/// Bounded gateway buffer matching `TunnelGatewayBuffer::PutI2NPMsg`: short
/// messages may share one 1003-byte cell, and the last follow-on of a
/// fragmented message leaves room for later messages in the same cell. The
/// reference's early-flush heuristic is preserved; a zero-length first fragment
/// is never emitted because the unpacker rejects zero sizes.
#[derive(Default)]
pub struct GatewayBuffer {
    current: Option<Zeroizing<Vec<u8>>>,
}
impl GatewayBuffer {
    pub fn new() -> Self {
        Self::default()
    }
    /// Bytes already buffered in the current, not-yet-wrapped cell.
    pub fn buffered(&self) -> usize {
        self.current.as_ref().map_or(0, |buffer| buffer.len())
    }
    /// Drop any buffered bytes without producing a cell (aborted send).
    pub fn discard(&mut self) {
        self.current = None;
    }
    fn flush(&mut self, cells: &mut Vec<Packed>) -> Result<(), Error> {
        if let Some(bytes) = self.current.take() {
            cells.push(wrap(&bytes)?);
        }
        Ok(())
    }
    /// Add one full I2NP frame and return cells completed by this call. Call
    /// [`finish`](Self::finish) to emit the partial cell at the end of a batch.
    /// On error the buffer may be partially updated and should be discarded.
    pub fn push(
        &mut self,
        delivery: Delivery,
        message: &Message<'_>,
    ) -> Result<Vec<Packed>, Error> {
        let bytes = Zeroizing::new(message.encode(Format::Full).map_err(|_| Error::Length)?);
        let base = instruction(delivery)?;
        let id = message.id().value().to_be_bytes();
        let mut cells = Vec::new();
        if self.current.is_none() {
            self.current = Some(Zeroizing::new(Vec::with_capacity(SPACE)));
        }
        let full = base.len() + bytes.len() + 2;
        let mut remaining = SPACE - self.current.as_ref().expect("current").len();
        let fresh = remaining == SPACE;
        if !fresh && full > remaining {
            let follow_ons = full / SPACE;
            let non_fit = (full + follow_ons * 7) % SPACE;
            if non_fit == 0 || non_fit > remaining || remaining < full / 5 {
                self.flush(&mut cells)?;
                self.current = Some(Zeroizing::new(Vec::with_capacity(SPACE)));
                remaining = SPACE;
            }
        }
        if full <= remaining {
            let buffer = self.current.as_mut().expect("current");
            buffer.extend_from_slice(&base);
            buffer.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            buffer.extend_from_slice(&bytes);
            if buffer.len() == SPACE {
                self.flush(&mut cells)?;
            }
            return Ok(cells);
        }
        // Delivery instructions plus a nonzero first fragment must fit, or the
        // partial cell is completed and the message restarts in a fresh cell.
        if base.len() + 7 > remaining {
            self.flush(&mut cells)?;
            return self.push(delivery, message);
        }
        let size = remaining - base.len() - 6;
        let rest = bytes.len() - size;
        let follow_ons = rest.div_ceil(SPACE - 7);
        if follow_ons > 63 {
            return Err(Error::Length);
        }
        let mut said = base;
        said[0] |= 8;
        said.extend_from_slice(&id);
        {
            let buffer = self.current.as_mut().expect("current");
            buffer.extend_from_slice(&said);
            buffer.extend_from_slice(&(size as u16).to_be_bytes());
            buffer.extend_from_slice(&bytes[..size]);
        }
        debug_assert_eq!(self.current.as_ref().expect("current").len(), SPACE);
        self.flush(&mut cells)?;
        let mut offset = size;
        for number in 1..=follow_ons {
            let left = bytes.len() - offset;
            let part = left.min(SPACE - 7);
            let last = number == follow_ons;
            let mut buffer = Zeroizing::new(Vec::with_capacity(SPACE));
            buffer.push(0x80 | ((number as u8) << 1) | u8::from(last));
            buffer.extend_from_slice(&id);
            buffer.extend_from_slice(&(part as u16).to_be_bytes());
            buffer.extend_from_slice(&bytes[offset..offset + part]);
            offset += part;
            if last {
                self.current = Some(buffer);
            } else {
                cells.push(wrap(&buffer)?);
            }
        }
        Ok(cells)
    }
    /// Wrap and return the remaining partial cell, if any.
    pub fn finish(&mut self) -> Result<Vec<Packed>, Error> {
        let mut cells = Vec::new();
        self.flush(&mut cells)?;
        Ok(cells)
    }
}

pub fn pack(delivery: Delivery, message: &Message<'_>) -> Result<Vec<Packed>, Error> {
    let mut buffer = GatewayBuffer::new();
    let mut cells = buffer.push(delivery, message)?;
    cells.extend(buffer.finish()?);
    Ok(cells)
}
impl From<TruncatedInput> for Error {
    fn from(_: TruncatedInput) -> Self {
        Self::Length
    }
}
pub struct Fragment<'a> {
    delivery: Option<Delivery>,
    id: Option<MessageId>,
    number: u8,
    last: bool,
    body: &'a [u8],
}
/// Validate all instruction boundaries before handing any fragments to the endpoint.
pub fn unpack(cell: &Cell) -> Result<Vec<Fragment<'_>>, Error> {
    let zero = cell[20..]
        .iter()
        .position(|b| *b == 0)
        .ok_or(Error::Length)?;
    let bytes = &cell[21 + zero..];
    if bytes.is_empty() {
        return Err(Error::Length);
    }
    if sha256_parts(&[bytes, &cell[..16]])[..4] != cell[16..20] {
        return Err(Error::Checksum);
    }
    parse(bytes)
}
fn parse(bytes: &[u8]) -> Result<Vec<Fragment<'_>>, Error> {
    let mut cursor = ByteCursor::new(bytes);
    let mut out = Vec::new();
    while !cursor.is_empty() {
        let flags = cursor.read_u8()?;
        let (delivery, id, number, last) = if flags & 0x80 != 0 {
            let n = (flags >> 1) & 63;
            if n == 0 {
                return Err(Error::Length);
            }
            (
                None,
                Some(MessageId::new(cursor.read_u32_be()?)),
                n,
                flags & 1 != 0,
            )
        } else {
            if flags & 0x17 != 0 {
                return Err(Error::Unsupported);
            }
            let dest = match flags >> 5 {
                0 => Delivery::Local,
                1 => Delivery::Tunnel(Target {
                    tunnel: TunnelId::new(cursor.read_u32_be()?),
                    router: RouterHash::from_bytes(cursor.read_array()?),
                }),
                2 => Delivery::Router(RouterHash::from_bytes(cursor.read_array()?)),
                _ => return Err(Error::Unsupported),
            };
            if !dest.valid() {
                return Err(Error::Route);
            }
            let id = if flags & 8 != 0 {
                Some(MessageId::new(cursor.read_u32_be()?))
            } else {
                None
            };
            (Some(dest), id, 0, id.is_none())
        };
        let size = cursor.read_u16_be()?;
        if size == 0 {
            return Err(Error::Length);
        }
        let body = cursor.read_bytes(usize::from(size))?;
        out.push(Fragment {
            delivery,
            id,
            number,
            last,
            body,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
