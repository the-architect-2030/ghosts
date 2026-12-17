use super::{RuntimeError, memory_size, wake_outside_lock};
use crate::limits::{Budget, Permit, Quota};
use crate::time::{Deadline, Monotonic};
use std::future::Future;
use std::pin::Pin;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

struct Entry {
    deadline: Deadline,
    fired: AtomicBool,
    closed: AtomicBool,
    waker: Mutex<Option<Waker>>,
    _memory: Permit,
}
struct State {
    now: Monotonic,
    entries: Vec<Weak<Entry>>,
    closed: bool,
}
struct Shared {
    state: Mutex<State>,
    capacity: usize,
    budget: Budget,
    _allocation: Permit,
}
pub struct TimerSet {
    shared: Arc<Shared>,
}
#[derive(Clone)]
pub struct TimerHandle {
    shared: Weak<Shared>,
    budget: Budget,
}
pub struct Sleep {
    entry: Arc<Entry>,
    permit: Option<Permit>,
}

impl TimerSet {
    pub fn new(capacity: usize, now: Monotonic, budget: Budget) -> Result<Self, RuntimeError> {
        if capacity == 0 || capacity > 4096 {
            return Err(RuntimeError::InvalidPolicy);
        }
        let allocation = budget.reserve(Quota::new(
            memory_size::<Weak<Entry>>(capacity, memory_size::<Shared>(1, 0)?)?,
            0,
            0,
            0,
            0,
            0,
        ))?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(capacity)
            .map_err(|_| RuntimeError::Limit)?;
        Ok(Self {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    now,
                    entries,
                    closed: false,
                }),
                capacity,
                budget,
                _allocation: allocation,
            }),
        })
    }
    pub fn handle(&self) -> TimerHandle {
        TimerHandle {
            shared: Arc::downgrade(&self.shared),
            budget: self.shared.budget.clone(),
        }
    }
    /// Explicit injected monotonic time; no wall clock, sleeping or hidden thread.
    pub fn advance(&mut self, now: Monotonic) -> Result<usize, RuntimeError> {
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| RuntimeError::Poisoned)?;
        if state.closed {
            return Err(RuntimeError::Closed);
        }
        if now < state.now {
            return Err(RuntimeError::ClockRegression);
        }
        state.now = now;
        let mut ready = Vec::new();
        state.entries.retain(|weak| {
            if let Some(entry) = weak.upgrade() {
                if entry.deadline.expired(now) {
                    entry.fired.store(true, Ordering::Release);
                    ready.push(entry);
                    false
                } else {
                    true
                }
            } else {
                false
            }
        });
        drop(state);
        for entry in &ready {
            let wake = entry
                .waker
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take();
            wake_outside_lock(wake);
        }
        Ok(ready.len())
    }
    pub fn close(&mut self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.closed = true;
        let entries = std::mem::take(&mut state.entries);
        drop(state);
        for entry in entries.into_iter().filter_map(|weak| weak.upgrade()) {
            entry.closed.store(true, Ordering::Release);
            let wake = entry
                .waker
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .take();
            wake_outside_lock(wake);
        }
    }
}
impl Drop for TimerSet {
    fn drop(&mut self) {
        self.close();
    }
}

impl TimerHandle {
    pub fn scoped(&self, budget: Budget) -> Result<Self, RuntimeError> {
        if !budget.is_within(&self.budget) {
            return Err(RuntimeError::WrongBudget);
        }
        Ok(Self {
            shared: self.shared.clone(),
            budget,
        })
    }
    pub fn sleep(&self, delay: Duration) -> Result<Sleep, RuntimeError> {
        let shared = self.shared.upgrade().ok_or(RuntimeError::Closed)?;
        let mut state = shared.state.lock().map_err(|_| RuntimeError::Poisoned)?;
        if state.closed {
            return Err(RuntimeError::Closed);
        }
        state.entries.retain(|entry| entry.strong_count() != 0);
        if state.entries.len() == shared.capacity {
            return Err(RuntimeError::Full);
        }
        let deadline = Deadline::after(state.now, delay).map_err(|_| RuntimeError::Limit)?;
        let permit = self.budget.reserve(Quota::new(0, 0, 0, 1, 0, 0))?;
        let memory = self
            .budget
            .reserve(Quota::new(memory_size::<Entry>(1, 0)?, 0, 0, 0, 0, 0))?;
        let entry = Arc::new(Entry {
            deadline,
            fired: AtomicBool::new(deadline.expired(state.now)),
            closed: AtomicBool::new(false),
            waker: Mutex::new(None),
            _memory: memory,
        });
        if !entry.fired.load(Ordering::Acquire) {
            state.entries.push(Arc::downgrade(&entry));
        }
        Ok(Sleep {
            entry,
            permit: Some(permit),
        })
    }
}
impl Future for Sleep {
    type Output = Result<(), RuntimeError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let new_waker = cx.waker().clone();
        let entry = self.entry.clone();
        let mut slot = match entry.waker.lock() {
            Ok(slot) => slot,
            Err(_) => return Poll::Ready(Err(RuntimeError::Poisoned)),
        };
        let result = if entry.closed.load(Ordering::Acquire) {
            Some(Err(RuntimeError::Closed))
        } else if entry.fired.load(Ordering::Acquire) {
            Some(Ok(()))
        } else {
            None
        };
        if let Some(result) = result {
            let old = slot.take();
            drop(slot);
            drop(old);
            self.permit.take();
            Poll::Ready(result)
        } else {
            let old = slot.replace(new_waker);
            drop(slot);
            drop(old);
            Poll::Pending
        }
    }
}
impl Drop for Sleep {
    fn drop(&mut self) {
        let old = self
            .entry
            .waker
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        drop(old);
    }
}
