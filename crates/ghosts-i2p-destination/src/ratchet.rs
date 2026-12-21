//! Ratchet plaintext framing and explicitly selected envelope codecs.
//! Only the caller that verified the packet may supply its tagset and index.
pub mod existing;
pub mod oneway;
use crate::garlic::{self, Clove};
use ghosts_i2p_core::{time::Timestamp, wire::ByteCursor};
use ghosts_i2p_protocol::i2np::MAX_MESSAGE;
use std::collections::BTreeSet;

pub(crate) const MAX_BLOCKS: usize = 256;
pub(crate) const MAX_ACKS: usize = 256;
pub(crate) const POSITIONS: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Length,
    Limit,
    Order,
    Flags,
    Time,
    Unsupported,
    Duplicate,
    WrongTagset,
    Garlic(garlic::Error),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ratchet payload: {self:?}")
    }
}
impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Position {
    pub tagset: u16,
    pub index: u16,
}

/// Syntactic next-key announcement. No agreement, rotation or trust implied.
pub struct NextKey<'a> {
    pub id: u16,
    pub request_reverse: bool,
    pub public: Option<&'a [u8; 32]>,
}
#[derive(Default)]
pub struct Payload<'a> {
    pub datetime: Option<u32>,
    pub cloves: Vec<Clove<'a>>,
    pub acknowledgements: Vec<Position>,
    pub ack_requested: bool,
    pub forward: Option<NextKey<'a>>,
    pub reverse: Option<NextKey<'a>>,
    /// Termination control block received (type 4). Callers must close the
    /// session after any delivery; the body is opaque and accepted like i2pd.
    pub termination: bool,
}

fn key<'a>(payload: &mut Payload<'a>, body: &'a [u8]) -> Result<(), Error> {
    let [flags, hi, lo, tail @ ..] = body else {
        return Err(Error::Length);
    };
    if flags & !7 != 0 || flags & 6 == 6 {
        return Err(Error::Flags);
    }
    let slot = if flags & 2 != 0 {
        &mut payload.reverse
    } else {
        &mut payload.forward
    };
    if slot.is_some() {
        return Err(Error::Duplicate);
    }
    let public = match (flags & 1, tail.len()) {
        (0, 0) => None,
        (1, 32) => Some(tail.try_into().map_err(|_| Error::Length)?),
        _ => return Err(Error::Length),
    };
    *slot = Some(NextKey {
        id: u16::from_be_bytes([*hi, *lo]),
        request_reverse: flags & 4 != 0,
        public,
    });
    Ok(())
}

/// Encode a nonempty prefix of verified receive positions within a plaintext
/// byte budget, including the three-byte block header. Never split a pair.
pub(crate) fn ack_block(
    positions: impl ExactSizeIterator<Item = Position>,
    budget: usize,
) -> Result<(Vec<u8>, usize), Error> {
    let count = positions
        .len()
        .min(MAX_ACKS)
        .min(budget.saturating_sub(3) / 4);
    if count == 0 {
        return Err(Error::Length);
    }
    let len = count * 4;
    let mut bytes = Vec::with_capacity(len + 3);
    bytes.push(8);
    bytes.extend_from_slice(&(len as u16).to_be_bytes());
    for pos in positions.take(count) {
        bytes.extend_from_slice(&pos.tagset.to_be_bytes());
        bytes.extend_from_slice(&pos.index.to_be_bytes());
    }
    Ok((bytes, count))
}

/// Parse one exact block stream. Unknown controls fail closed. All lengths,
/// order and clove boundaries are checked before returning any actions.
pub fn parse(bytes: &[u8], wall: Timestamp) -> Result<Payload<'_>, Error> {
    if bytes.is_empty() || bytes.len() > MAX_MESSAGE {
        return Err(Error::Length);
    }
    let mut c = ByteCursor::new(bytes);
    let mut result = Payload::default();
    let mut ids = BTreeSet::new();
    let mut acks = BTreeSet::new();
    let mut count = 0;
    while !c.is_empty() {
        count += 1;
        if count > MAX_BLOCKS {
            return Err(Error::Limit);
        }
        let kind = c.read_u8().map_err(|_| Error::Length)?;
        let len = c.read_u16_be().map_err(|_| Error::Length)?;
        let body = c.read_bytes(usize::from(len)).map_err(|_| Error::Length)?;
        match kind {
            0 => {
                if count != 1 {
                    return Err(Error::Order);
                }
                let secs = u32::from_be_bytes(body.try_into().map_err(|_| Error::Length)?);
                if wall.seconds().abs_diff(u64::from(secs)) > 60 {
                    return Err(Error::Time);
                }
                result.datetime = Some(secs);
            }
            4 => result.termination = true,
            7 => key(&mut result, body)?,
            8 => {
                let (pairs, left) = body.as_chunks::<4>();
                if pairs.is_empty() || !left.is_empty() {
                    return Err(Error::Length);
                }
                if result.acknowledgements.len() + pairs.len() > MAX_ACKS {
                    return Err(Error::Limit);
                }
                for &[a, b, c, d] in pairs {
                    let pos = Position {
                        tagset: u16::from_be_bytes([a, b]),
                        index: u16::from_be_bytes([c, d]),
                    };
                    if !acks.insert(pos) {
                        return Err(Error::Duplicate);
                    }
                    result.acknowledgements.push(pos);
                }
            }
            9 => {
                if body != [0] {
                    return Err(Error::Flags);
                }
                if result.ack_requested {
                    return Err(Error::Duplicate);
                }
                result.ack_requested = true;
            }
            11 => {
                let clove = garlic::modern(body, wall).map_err(Error::Garlic)?;
                if !ids.insert(clove.message.id()) {
                    return Err(Error::Duplicate);
                }
                result.cloves.push(clove);
            }
            254 => {
                if !c.is_empty() {
                    return Err(Error::Order);
                }
            }
            _ => return Err(Error::Unsupported),
        }
    }
    Ok(result)
}

/// One non-cloneable bitmap per authenticated receive tagset. Out-of-order
/// positions are valid once. Drop with the tagset; never reset for the same key.
pub struct Receiver {
    tagset: u16,
    used: [u64; POSITIONS / 64],
}
impl Receiver {
    pub fn new(tagset: u16) -> Self {
        Self {
            tagset,
            used: [0; POSITIONS / 64],
        }
    }
    /// A proven tag is spent even if the authenticated plaintext is malformed.
    /// Never call this on unauthenticated packets or on speculative tag matches.
    pub fn receive<'a>(
        &mut self,
        pos: Position,
        bytes: &'a [u8],
        wall: Timestamp,
    ) -> Result<Payload<'a>, Error> {
        if pos.tagset != self.tagset {
            return Err(Error::WrongTagset);
        }
        let n = usize::from(pos.index);
        let word = self.used.get_mut(n / 64).ok_or(Error::Limit)?;
        let bit = 1u64 << (n % 64);
        if *word & bit != 0 {
            return Err(Error::Duplicate);
        }
        *word |= bit;
        parse(bytes, wall)
    }
}
