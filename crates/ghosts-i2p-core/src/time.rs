//! Checked wall timestamps, monotonic deadlines, and bounded time adjustment.
//! No system clock mutation, DNS or implicit network activity. Network samples
//! must be correlated/validated by an adapter; NTP/peer time is not authentication.

use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub mod ntp;
pub mod sync;

/// Time errors contain no peer addresses or packet contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeError {
    Overflow,
    BeforeEpoch,
    InvalidRange,
    Expired,
    Future,
    Policy,
    Sample,
    ClockRegression,
}
impl fmt::Display for TimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "time error: {self:?}")
    }
}
impl std::error::Error for TimeError {}

/// Milliseconds since Unix epoch. Explicitly distinct from monotonic time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp(u64);
impl Timestamp {
    /// Constructs a wire timestamp in milliseconds.
    pub const fn from_millis(value: u64) -> Self {
        Self(value)
    }
    /// Converts seconds with checked multiplication.
    pub fn from_seconds(value: u64) -> Result<Self, TimeError> {
        value.checked_mul(1000).map(Self).ok_or(TimeError::Overflow)
    }
    /// Raw millisecond value.
    pub const fn millis(self) -> u64 {
        self.0
    }
    /// Whole epoch seconds.
    pub const fn seconds(self) -> u64 {
        self.0 / 1000
    }
    /// Whole epoch minutes, with the reference's u32 representation limit.
    pub fn minutes(self) -> Result<u32, TimeError> {
        u32::try_from(self.0 / 60_000).map_err(|_| TimeError::Overflow)
    }
    /// Whole epoch hours, checked rather than truncated.
    pub fn hours(self) -> Result<u32, TimeError> {
        u32::try_from(self.0 / 3_600_000).map_err(|_| TimeError::Overflow)
    }
    /// Applies a signed offset without unsigned wraparound.
    pub fn adjusted(self, millis: i64) -> Result<Self, TimeError> {
        let value = i128::from(self.0) + i128::from(millis);
        if value < 0 {
            return Err(TimeError::BeforeEpoch);
        }
        u64::try_from(value)
            .map(Self)
            .map_err(|_| TimeError::Overflow)
    }
    /// Formats UTC Gregorian date as YYYYMMDD, limited to years 1970..9999.
    /// Uses bounded 400-year cycles, independent of locale/time_t/platform APIs.
    pub fn date(self) -> Result<String, TimeError> {
        let mut days = self.seconds() / 86_400;
        if days > 2_932_896 {
            return Err(TimeError::Overflow);
        }
        let mut year = 1970 + (days / 146_097) * 400;
        days %= 146_097;
        let leap = |year: u64| {
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
        };
        loop {
            let year_days = if leap(year) { 366 } else { 365 };
            if days < year_days {
                break;
            }
            days -= year_days;
            year += 1;
        }
        let months = [
            31,
            if leap(year) { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ];
        let mut month = 1;
        for length in months {
            if days < length {
                break;
            }
            days -= length;
            month += 1;
        }
        Ok(format!("{year:04}{month:02}{:02}", days + 1))
    }
    /// Date of the next UTC day, with year/overflow checks.
    pub fn next_day(self) -> Result<String, TimeError> {
        self.0
            .checked_add(86_400_000)
            .map(Self)
            .ok_or(TimeError::Overflow)?
            .date()
    }
}

/// Microseconds elapsed within one injected monotonic clock's domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Monotonic(u64);
impl Monotonic {
    /// Useful for deterministic adapters/tests; do not mix different clock origins.
    pub const fn from_micros(value: u64) -> Self {
        Self(value)
    }
    /// Domain-local microseconds.
    pub const fn micros(self) -> u64 {
        self.0
    }
    /// Checked elapsed duration; rejects a regressing source.
    pub fn elapsed_since(self, earlier: Self) -> Result<Duration, TimeError> {
        self.0
            .checked_sub(earlier.0)
            .map(Duration::from_micros)
            .ok_or(TimeError::ClockRegression)
    }
}

/// A deadline is never based on wall time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deadline(Monotonic);
impl Deadline {
    /// Creates a deadline; sub-microsecond delays round upward, never fire early.
    pub fn after(now: Monotonic, delay: Duration) -> Result<Self, TimeError> {
        let micros = delay.as_nanos().div_ceil(1000);
        let micros = u64::try_from(micros).map_err(|_| TimeError::Overflow)?;
        now.0
            .checked_add(micros)
            .map(|value| Self(Monotonic(value)))
            .ok_or(TimeError::Overflow)
    }
    /// Equality is expired.
    pub fn expired(self, now: Monotonic) -> bool {
        now >= self.0
    }
    /// Nonnegative remaining time.
    pub fn remaining(self, now: Monotonic) -> Duration {
        Duration::from_micros(self.0.0.saturating_sub(now.0))
    }
}

/// Clock injection boundary; samples do not share units implicitly.
pub trait Clock {
    /// Unadjusted wall timestamp.
    fn wall(&self) -> Result<Timestamp, TimeError>;
    /// Monotonic time since this clock instance's origin.
    fn monotonic(&self) -> Result<Monotonic, TimeError>;
}

/// Real clock adapter; constructing it does not change OS time or start work.
pub struct SystemClock {
    origin: Instant,
}
impl Default for SystemClock {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}
impl Clock for SystemClock {
    fn wall(&self) -> Result<Timestamp, TimeError> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| TimeError::BeforeEpoch)?;
        u64::try_from(elapsed.as_millis())
            .map(Timestamp)
            .map_err(|_| TimeError::Overflow)
    }
    fn monotonic(&self) -> Result<Monotonic, TimeError> {
        u64::try_from(self.origin.elapsed().as_micros())
            .map(Monotonic)
            .map_err(|_| TimeError::Overflow)
    }
}

/// Explicitly advanced clock for simulations. No sleeping or system-time changes.
#[derive(Debug, Clone)]
pub struct VirtualClock {
    wall: Timestamp,
    mono: Monotonic,
}
impl VirtualClock {
    /// Creates independent wall/monotonic origins.
    pub const fn new(wall: Timestamp, mono: Monotonic) -> Self {
        Self { wall, mono }
    }
    /// Atomically advances both clocks, rejecting lossy sub-millisecond wall steps.
    pub fn advance(&mut self, duration: Duration) -> Result<(), TimeError> {
        if !duration.subsec_nanos().is_multiple_of(1_000_000) {
            return Err(TimeError::InvalidRange);
        }
        let wall = u64::try_from(duration.as_millis()).map_err(|_| TimeError::Overflow)?;
        let mono = u64::try_from(duration.as_micros()).map_err(|_| TimeError::Overflow)?;
        let wall = self.wall.0.checked_add(wall).ok_or(TimeError::Overflow)?;
        let mono = self.mono.0.checked_add(mono).ok_or(TimeError::Overflow)?;
        self.wall = Timestamp(wall);
        self.mono = Monotonic(mono);
        Ok(())
    }
    /// Simulates a wall-clock jump without changing deadlines.
    pub fn set_wall(&mut self, wall: Timestamp) {
        self.wall = wall;
    }
}
impl Clock for VirtualClock {
    fn wall(&self) -> Result<Timestamp, TimeError> {
        Ok(self.wall)
    }
    fn monotonic(&self) -> Result<Monotonic, TimeError> {
        Ok(self.mono)
    }
}

/// Validates a bounded signed/publication lifetime. No skew extends expiration.
pub fn validate_lifetime(
    published: Timestamp,
    expires: Timestamp,
    now: Timestamp,
    future_skew: Duration,
    max_lifetime: Duration,
) -> Result<(), TimeError> {
    let lifetime = expires
        .0
        .checked_sub(published.0)
        .ok_or(TimeError::InvalidRange)?;
    if lifetime == 0 || u128::from(lifetime) > max_lifetime.as_millis() {
        return Err(TimeError::InvalidRange);
    }
    if published.0 > now.0 && u128::from(published.0 - now.0) > future_skew.as_millis() {
        return Err(TimeError::Future);
    }
    if expires <= now {
        return Err(TimeError::Expired);
    }
    Ok(())
}

/// Bounds unauthenticated peer/NTP influence. Source IDs must represent distinct
/// independently selected peers/servers; this module cannot establish diversity.
#[derive(Debug, Clone, Copy)]
pub struct AdjustmentPolicy {
    /// Absolute offset cap in milliseconds.
    pub max_offset_ms: u64,
    /// Maximum request RTT.
    pub max_rtt: Duration,
    /// Samples/accepted offset expire after this monotonic duration.
    pub freshness: Duration,
    /// Required distinct sources (at least three).
    pub quorum: usize,
    /// Maximum tracked sources (bounded by 64).
    pub capacity: usize,
    /// Maximum offset spread across the whole sample set.
    pub max_spread_ms: u64,
}

/// Bounded consensus state; only the application-visible timestamp is adjusted.
pub struct TimeAdjuster {
    policy: AdjustmentPolicy,
    samples: Vec<(u64, i64, Monotonic)>,
    accepted: Option<(i64, Monotonic)>,
    last_seen: Monotonic,
}
impl TimeAdjuster {
    /// Validates policy before allocating at most 64 sample slots.
    pub fn new(policy: AdjustmentPolicy) -> Result<Self, TimeError> {
        if policy.quorum < 3
            || policy.capacity < policy.quorum
            || policy.capacity > 64
            || policy.max_offset_ms > i64::MAX as u64
            || policy.freshness.is_zero()
            || policy.max_rtt.is_zero()
        {
            return Err(TimeError::Policy);
        }
        Ok(Self {
            policy,
            samples: Vec::with_capacity(policy.capacity),
            accepted: None,
            last_seen: Monotonic(0),
        })
    }
    /// Adds/replaces a source sample. Repeated IDs do not count as new votes.
    /// Rejects regressions, outliers and excess work/state. Returns whether this
    /// sample established a fresh bounded consensus; it does not set OS time.
    pub fn submit(
        &mut self,
        source: u64,
        offset_ms: i64,
        rtt: Duration,
        now: Monotonic,
    ) -> Result<bool, TimeError> {
        if now < self.last_seen {
            return Err(TimeError::ClockRegression);
        }
        if offset_ms.unsigned_abs() > self.policy.max_offset_ms || rtt > self.policy.max_rtt {
            return Err(TimeError::Sample);
        }
        self.samples.retain(|(_, _, seen)| {
            now.elapsed_since(*seen)
                .is_ok_and(|age| age < self.policy.freshness)
        });
        let index = self.samples.iter().position(|(id, _, _)| *id == source);
        if index.is_none() && self.samples.len() == self.policy.capacity {
            return Err(TimeError::Policy);
        }
        if let Some(index) = index {
            self.samples[index] = (source, offset_ms, now);
        } else {
            self.samples.push((source, offset_ms, now));
        }
        self.last_seen = now;
        if self.samples.len() < self.policy.quorum {
            return Ok(false);
        }
        let mut offsets: Vec<_> = self.samples.iter().map(|(_, offset, _)| *offset).collect();
        offsets.sort_unstable();
        let spread = i128::from(offsets[offsets.len() - 1]) - i128::from(offsets[0]);
        if spread > i128::from(self.policy.max_spread_ms) {
            return Ok(false);
        }
        // A single updating source must not extend a consensus beyond the
        // freshness of the observations that supplied its other votes.
        let oldest = self
            .samples
            .iter()
            .map(|(_, _, seen)| *seen)
            .min()
            .ok_or(TimeError::Policy)?;
        self.accepted = Some((offsets[offsets.len() / 2], oldest));
        Ok(true)
    }
    /// Returns a protocol timestamp using a fresh consensus or zero adjustment.
    /// A regressing monotonic input is an error, never a way to revive old samples.
    pub fn adjusted(&self, wall: Timestamp, now: Monotonic) -> Result<Timestamp, TimeError> {
        if now < self.last_seen {
            return Err(TimeError::ClockRegression);
        }
        let offset = self
            .accepted
            .filter(|(_, seen)| {
                now.elapsed_since(*seen)
                    .is_ok_and(|age| age < self.policy.freshness)
            })
            .map_or(0, |(offset, _)| offset);
        wall.adjusted(offset)
    }
}

/// Poll scheduling state for a future async adapter. No retry loops or sleeping.
#[derive(Debug)]
pub struct SyncSchedule {
    next: Option<Deadline>,
    interval: Duration,
    retry: Duration,
}
impl SyncSchedule {
    /// Starts immediately due; zero intervals are rejected.
    pub fn new(interval: Duration, retry: Duration) -> Result<Self, TimeError> {
        if interval.is_zero() || retry.is_zero() {
            return Err(TimeError::Policy);
        }
        Ok(Self {
            next: Some(Deadline(Monotonic(0))),
            interval,
            retry,
        })
    }
    /// Whether the adapter should attempt one request.
    pub fn due(&self, now: Monotonic) -> bool {
        self.next.is_some_and(|deadline| deadline.expired(now))
    }
    /// Time until the next attempt is due; `Some(0)` means now and `None`
    /// means the schedule was stopped.
    pub fn wait(&self, now: Monotonic) -> Option<Duration> {
        self.next.map(|deadline| deadline.remaining(now))
    }
    /// Records success/failure and the corresponding bounded next poll time.
    /// A stopped schedule cannot restart accidentally.
    pub fn completed(&mut self, now: Monotonic, success: bool) -> Result<(), TimeError> {
        if self.next.is_some() {
            self.next = Some(Deadline::after(
                now,
                if success { self.interval } else { self.retry },
            )?);
        }
        Ok(())
    }
    /// Cancels future polls.
    pub fn stop(&mut self) {
        self.next = None;
    }
}
