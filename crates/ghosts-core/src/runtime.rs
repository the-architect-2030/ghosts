//! Bounded cooperative runtime kernel with a `mio`-backed I/O reactor and an
//! autonomous event-loop driver. This is not a sandbox for hostile Rust code.
//! Futures must not block in poll; blocking jobs must finish or cooperate with
//! cancellation. See docs/M07.md for shutdown and edge-triggered I/O limits.
use crate::limits::BudgetError;
use std::fmt;
use std::sync::{Condvar, Mutex};
use std::time::Duration;

mod channel;
mod driver;
mod executor;
mod reactor;
mod timers;
mod workers;
pub use channel::{Delivery, Receiver, SendError, SendFuture, Sender, channel};
pub use driver::{Driver, DriverReport};
pub use executor::{Executor, RunReport, TaskFailure, TaskHandle, TaskStatus};
pub use reactor::{
    AsyncListener, AsyncStream, ListenerSource, MAX_EVENTS, MAX_SOURCES, Reactor, ReactorHandle,
};
pub use timers::{Sleep, TimerHandle, TimerSet};
pub use workers::{
    BlockingPool, Cancellation, CpuSubmitter, JobHandle, PoolConfig, PoolReport, Shutdown,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeError {
    InvalidPolicy,
    Limit,
    Full,
    Closed,
    WrongBudget,
    Poisoned,
    ClockRegression,
    ThreadSpawn,
    Budget(BudgetError),
}
impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "runtime error: {self:?}")
    }
}
impl std::error::Error for RuntimeError {}
impl From<BudgetError> for RuntimeError {
    fn from(error: BudgetError) -> Self {
        Self::Budget(error)
    }
}

#[derive(Default)]
pub(super) struct Notify {
    ready: Mutex<bool>,
    changed: Condvar,
}
impl Notify {
    pub fn signal(&self) {
        *self.ready.lock().unwrap_or_else(|error| error.into_inner()) = true;
        self.changed.notify_all();
    }
    fn wait(&self, timeout: Duration) -> Result<bool, RuntimeError> {
        if timeout > Duration::from_secs(86_400) {
            return Err(RuntimeError::InvalidPolicy);
        }
        let state = self.ready.lock().map_err(|_| RuntimeError::Poisoned)?;
        let (mut state, _) = self
            .changed
            .wait_timeout_while(state, timeout, |ready| !*ready)
            .map_err(|_| RuntimeError::Poisoned)?;
        let ready = *state;
        *state = false;
        Ok(ready)
    }
}

fn memory_size<T>(count: usize, extra: u64) -> Result<u64, RuntimeError> {
    let bytes = std::mem::size_of::<T>()
        .checked_mul(count)
        .ok_or(RuntimeError::Limit)?;
    u64::try_from(bytes)
        .ok()
        .and_then(|bytes| bytes.checked_add(extra))
        .ok_or(RuntimeError::Limit)
}

pub(super) fn wake_outside_lock(waker: Option<std::task::Waker>) {
    if let Some(waker) = waker {
        waker.wake();
    }
}
