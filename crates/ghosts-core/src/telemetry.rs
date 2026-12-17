//! Privacy-by-construction logs and fixed-cardinality aggregate counters. No
//! arbitrary message strings, labels, peer IDs, destination hashes or raw errors.
use crate::config::LogLevel;
use crate::limits::{BudgetError, TokenBucket};
use crate::time::Monotonic;
use std::collections::VecDeque;
use std::fmt;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum Metric {
    BytesSent,
    BytesReceived,
    MessagesDropped,
    AuthFailures,
    BudgetRejected,
    QueueRejected,
    LogDropped,
    TasksCompleted,
    TasksFailed,
    TasksCancelled,
    JobsCompleted,
    JobsFailed,
    JobsCancelled,
}
pub const METRIC_COUNT: usize = 13;

/// Fixed counters; no registry API accepts untrusted labels or creates series.
pub struct Counters {
    values: [AtomicU64; METRIC_COUNT],
}
impl Default for Counters {
    fn default() -> Self {
        Self {
            values: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}
impl Counters {
    /// Overflow does not wrap/reset counters or affect authentication policy.
    pub fn add(&self, metric: Metric, amount: u64) -> Result<(), CounterOverflow> {
        let counter = &self.values[metric as usize];
        let mut previous = counter.load(Ordering::Relaxed);
        loop {
            let next = previous.checked_add(amount).ok_or(CounterOverflow)?;
            match counter.compare_exchange_weak(
                previous,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(()),
                Err(observed) => previous = observed,
            }
        }
    }
    /// Each counter is atomic; a live multi-counter snapshot is not transactional.
    pub fn snapshot(&self) -> CounterSnapshot {
        CounterSnapshot {
            values: std::array::from_fn(|index| self.values[index].load(Ordering::Relaxed)),
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterOverflow;
impl fmt::Display for CounterOverflow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("counter overflow")
    }
}
impl std::error::Error for CounterOverflow {}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CounterSnapshot {
    values: [u64; METRIC_COUNT],
}
impl CounterSnapshot {
    pub fn get(self, metric: Metric) -> u64 {
        self.values[metric as usize]
    }
}

/// Formatting deliberately never calls the wrapped value's Display/Debug.
/// Not a zeroizing secret container or permission to expose secrets elsewhere.
pub struct Sensitive<'a, T: ?Sized>(&'a T);
impl<'a, T: ?Sized> Sensitive<'a, T> {
    pub const fn new(value: &'a T) -> Self {
        Self(value)
    }
}
impl<T: ?Sized> fmt::Debug for Sensitive<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = self.0;
        f.write_str("[REDACTED]")
    }
}
impl<T: ?Sized> fmt::Display for Sensitive<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Debug,
    Info,
    Warn,
    Error,
    Critical,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Starting,
    Stopping,
    Stopped,
    InvalidInput,
    AuthenticationFailed,
    BudgetExhausted,
    QueueFull,
    TaskFailed,
    TaskCancelled,
    StorageFailed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogRecord {
    pub at: Monotonic,
    pub severity: Severity,
    pub event: Event,
}
impl LogRecord {
    /// Fixed vocabulary only. No identities, thread IDs, timestamps or raw values
    /// in the default line format. Caller controls the sink (including stdout/file).
    pub fn write_to(&self, output: &mut impl Write) -> std::io::Result<()> {
        writeln!(output, "{:?} {:?}", self.severity, self.event)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogError {
    InvalidPolicy,
    Full,
    RateLimited,
    ClockRegression,
}
impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "log error: {self:?}")
    }
}
impl std::error::Error for LogError {}

/// A bounded actor-owned buffer. No background logger, global sink or blocking
/// file output occurs on admission. Drain using a separately supervised adapter.
pub struct Logger {
    minimum: LogLevel,
    records: VecDeque<LogRecord>,
    capacity: usize,
    rate: TokenBucket,
    pub counters: Counters,
}
impl Logger {
    pub fn new(
        minimum: LogLevel,
        capacity: usize,
        burst: u64,
        per_second: u64,
        now: Monotonic,
    ) -> Result<Self, LogError> {
        if capacity == 0 || capacity > 4096 {
            return Err(LogError::InvalidPolicy);
        }
        let rate = TokenBucket::new(burst, per_second, now).map_err(|_| LogError::InvalidPolicy)?;
        let mut records = VecDeque::new();
        records
            .try_reserve_exact(capacity)
            .map_err(|_| LogError::InvalidPolicy)?;
        Ok(Self {
            minimum,
            records,
            capacity,
            rate,
            counters: Counters::default(),
        })
    }
    pub fn set_level(&mut self, minimum: LogLevel) {
        self.minimum = minimum;
    }
    /// Returns false for filtered/disabled messages. Full/rate rejection is
    /// explicit and never recursively logged. No caller-controlled text accepted.
    pub fn record(
        &mut self,
        now: Monotonic,
        severity: Severity,
        event: Event,
    ) -> Result<bool, LogError> {
        let threshold = match self.minimum {
            LogLevel::Debug => Severity::Debug,
            LogLevel::Info => Severity::Info,
            LogLevel::Warn => Severity::Warn,
            LogLevel::Error => Severity::Error,
            LogLevel::Critical => Severity::Critical,
            LogLevel::None => return Ok(false),
        };
        if severity < threshold {
            return Ok(false);
        }
        if self.records.len() == self.capacity {
            let _ = self.counters.add(Metric::LogDropped, 1);
            return Err(LogError::Full);
        }
        self.rate.take(1, now).map_err(|error| {
            let _ = self.counters.add(Metric::LogDropped, 1);
            if error == BudgetError::ClockRegression {
                LogError::ClockRegression
            } else {
                LogError::RateLimited
            }
        })?;
        self.records.push_back(LogRecord {
            at: now,
            severity,
            event,
        });
        Ok(true)
    }
    pub fn pop(&mut self) -> Option<LogRecord> {
        self.records.pop_front()
    }
    pub fn len(&self) -> usize {
        self.records.len()
    }
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}
