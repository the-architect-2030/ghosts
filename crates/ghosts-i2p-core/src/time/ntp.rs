//! Bounded, unauthenticated SNTP wire engine, not a network client.
//! An adapter must bind replies to the requested server endpoint and apply
//! TimeAdjuster consensus. Timestamp correlation alone does not prevent spoofing.

use super::{TimeError, Timestamp};
use crate::wire::ByteCursor;
use std::time::Duration;

const UNIX_DELTA: u64 = 2_208_988_800;
const ERA: u64 = 1u64 << 32;

fn stamp(timestamp: Timestamp) -> [u8; 8] {
    let seconds = (timestamp.seconds() + UNIX_DELTA) as u32;
    let fraction = (((timestamp.millis() % 1000) << 32) / 1000) as u32;
    let mut bytes = [0; 8];
    bytes[..4].copy_from_slice(&seconds.to_be_bytes());
    bytes[4..].copy_from_slice(&fraction.to_be_bytes());
    bytes
}

fn parse_stamp(bytes: &[u8], reference: Timestamp) -> Result<Timestamp, TimeError> {
    let mut cursor = ByteCursor::new(bytes);
    let seconds = u64::from(cursor.read_u32_be().map_err(|_| TimeError::Sample)?);
    let fraction = u64::from(cursor.read_u32_be().map_err(|_| TimeError::Sample)?);
    if seconds == 0 && fraction == 0 {
        return Err(TimeError::Sample);
    }
    let reference_ntp = reference.seconds() + UNIX_DELTA;
    let base = (reference_ntp / ERA) * ERA;
    let mut candidates = [None; 3];
    candidates[0] = base.checked_add(seconds);
    candidates[1] = base
        .checked_sub(ERA)
        .and_then(|era| era.checked_add(seconds));
    candidates[2] = base
        .checked_add(ERA)
        .and_then(|era| era.checked_add(seconds));
    let closest = candidates
        .into_iter()
        .flatten()
        .min_by_key(|value| value.abs_diff(reference_ntp))
        .ok_or(TimeError::Sample)?;
    if closest.abs_diff(reference_ntp) >= ERA / 2 {
        return Err(TimeError::Sample);
    }
    let unix = closest
        .checked_sub(UNIX_DELTA)
        .ok_or(TimeError::BeforeEpoch)?;
    unix.checked_mul(1000)
        .and_then(|whole| whole.checked_add((fraction * 1000) >> 32))
        .map(Timestamp::from_millis)
        .ok_or(TimeError::Overflow)
}

/// A single timestamp-correlated 48-byte version-4 client request.
pub struct Request {
    bytes: [u8; 48],
    sent: Timestamp,
}

/// Validated wire timing observation, still unauthenticated and untrusted until
/// caller endpoint checks/diversity/consensus. Offset is in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    /// Server minus local clock estimate.
    pub offset_ms: i64,
    /// Network RTT excluding server processing time.
    pub round_trip: Duration,
}

impl Request {
    /// Builds a request; no entropy, socket, DNS or global state is used.
    pub fn new(sent: Timestamp) -> Self {
        let mut bytes = [0; 48];
        bytes[0] = 0x23; // LI=0, VN=4, mode=3.
        bytes[40..48].copy_from_slice(&stamp(sent));
        Self { bytes, sent }
    }
    /// Bytes for an explicitly enabled, externally supervised adapter to send.
    pub fn bytes(&self) -> &[u8; 48] {
        &self.bytes
    }

    /// Parses exactly one classic SNTP response. Rejects extensions/auth trailers
    /// (unsupported), wrong origin/version/mode, KoD/unsynchronized servers,
    /// zero timestamps, high dispersion, excessive delays and wall-clock jumps.
    /// `elapsed` must come from a monotonic clock for this outstanding request.
    pub fn observe(
        &self,
        packet: &[u8],
        received: Timestamp,
        elapsed: Duration,
        max_rtt: Duration,
    ) -> Result<Observation, TimeError> {
        if packet.len() != 48 || elapsed > max_rtt || max_rtt.is_zero() {
            return Err(TimeError::Sample);
        }
        let version = (packet[0] >> 3) & 7;
        if packet[0] >> 6 == 3
            || !matches!(version, 3 | 4)
            || packet[0] & 7 != 4
            || !(1..=15).contains(&packet[1])
            || packet[24..32] != self.bytes[40..48]
        {
            return Err(TimeError::Sample);
        }
        let mut dispersion = ByteCursor::new(&packet[8..12]);
        // Unsigned 16.16 root dispersion, maximum one second for this profile.
        if dispersion.read_u32_be().map_err(|_| TimeError::Sample)? > 65_536 {
            return Err(TimeError::Sample);
        }
        let t2 = parse_stamp(&packet[32..40], self.sent)?;
        let t3 = parse_stamp(&packet[40..48], self.sent)?;
        let wall_elapsed = received
            .millis()
            .checked_sub(self.sent.millis())
            .ok_or(TimeError::ClockRegression)?;
        let elapsed_ms = u64::try_from(elapsed.as_millis()).map_err(|_| TimeError::Overflow)?;
        if wall_elapsed.abs_diff(elapsed_ms) > 1000 {
            return Err(TimeError::ClockRegression);
        }
        let processing = t3
            .millis()
            .checked_sub(t2.millis())
            .ok_or(TimeError::Sample)?;
        let delay = elapsed_ms
            .checked_sub(processing)
            .ok_or(TimeError::Sample)?;
        let offset = ((i128::from(t2.millis()) - i128::from(self.sent.millis()))
            + (i128::from(t3.millis()) - i128::from(received.millis())))
            / 2;
        Ok(Observation {
            offset_ms: i64::try_from(offset).map_err(|_| TimeError::Overflow)?,
            round_trip: Duration::from_millis(delay),
        })
    }
}
