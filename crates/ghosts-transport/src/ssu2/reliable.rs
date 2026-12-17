//! Bounded ACK ranges and fragment framing. Inputs must come from an
//! authenticated data packet. Wire ACKs carry descending NACK/ACK runs.
use super::packet::{Error, MAX_BODY, WINDOW};
use std::collections::BTreeSet;

pub fn parse_ack(body: &[u8]) -> Result<BTreeSet<u32>, Error> {
    if !(5..=69).contains(&body.len()) || body.len().is_multiple_of(2) {
        return Err(Error::InvalidAck);
    }
    let top = u32::from_be_bytes(body[..4].try_into().expect("ACK prefix"));
    let mut first = top
        .checked_sub(u32::from(body[4]))
        .ok_or(Error::InvalidAck)?;
    let mut values: BTreeSet<_> = (first..=top).collect();
    for &[nacks, acks] in body[5..].as_chunks::<2>().0 {
        if nacks == 0 && acks == 0 {
            return Err(Error::InvalidAck);
        }
        let end = first
            .checked_sub(u32::from(nacks))
            .ok_or(Error::InvalidAck)?;
        first = end.checked_sub(u32::from(acks)).ok_or(Error::InvalidAck)?;
        if top - first >= WINDOW {
            return Err(Error::InvalidAck);
        }
        values.extend(first..end);
    }
    Ok(values)
}

/// Emit most recent acknowledgements first, leaving older ranges out when the
/// 32-pair wire budget is spent. Never imply receipt of an absent packet.
pub fn encode_ack(numbers: &BTreeSet<u32>) -> Result<Vec<u8>, Error> {
    let top = *numbers.last().ok_or(Error::InvalidAck)?;
    if top - numbers.first().copied().expect("nonempty") >= WINDOW {
        return Err(Error::InvalidAck);
    }
    let mut out = top.to_be_bytes().to_vec();
    let mut next = top;
    let mut count = 0u8;
    while next > 0 && count < 255 && numbers.contains(&(next - 1)) {
        count += 1;
        next -= 1;
    }
    out.push(count);
    while next > 0 && out.len() < 69 {
        let Some(&lower) = numbers.range(..next).next_back() else {
            break;
        };
        let gap = (next - lower - 1).min(255) as u8;
        next -= u32::from(gap);
        let mut run = 0u8;
        while next > 0 && run < 255 && numbers.contains(&(next - 1)) {
            run += 1;
            next -= 1;
        }
        out.extend_from_slice(&[gap, run]);
    }
    Ok(out)
}

/// Validates block framing before returning any content. A bounded packet
/// contains at most floor(MAX_BODY/3) empty blocks.
pub fn blocks(mut bytes: &[u8]) -> Result<Vec<(u8, &[u8])>, Error> {
    if bytes.len() > MAX_BODY {
        return Err(Error::Length);
    }
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let [kind, hi, lo, tail @ ..] = bytes else {
            return Err(Error::Length);
        };
        let n = usize::from(u16::from_be_bytes([*hi, *lo]));
        let (block, rest) = tail.split_at_checked(n).ok_or(Error::Length)?;
        if *kind == 254 && !rest.is_empty() {
            return Err(Error::Length);
        }
        if *kind == 12 {
            parse_ack(block)?;
        }
        result.push((*kind, block));
        bytes = rest;
    }
    Ok(result)
}
