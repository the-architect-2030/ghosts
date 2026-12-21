use super::{RuntimeError, memory_size, wake_outside_lock};
use crate::limits::{Budget, Permit, Quota, Resource};
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll, Waker};

/// Upper bound on concurrently waiting `SendFuture`s per channel. Registrations
/// beyond this displace (and wake) the oldest waiter so progress cannot stall.
const SEND_WAITERS_MAX: usize = 64;

/// Wakes every collected sender waker. Must be called after releasing the lock.
fn wake_waiters(waiters: Vec<Waker>) {
    for waker in waiters {
        waker.wake();
    }
}

struct Queued<T> {
    message: Delivery<T>,
    _slot: Permit,
}
struct State<T> {
    queue: VecDeque<Queued<T>>,
    closed: bool,
    senders: usize,
    receiver: Option<Waker>,
    /// Bounded set of waiters blocked in `SendFuture`. See `SEND_WAITERS_MAX`.
    send_waiters: Vec<Waker>,
}
struct Shared<T> {
    state: Mutex<State<T>>,
    changed: Condvar,
    capacity: usize,
    budget: Budget,
    _allocation: Permit,
}

/// Message ownership retains its memory reservation until delivery is dropped.
/// No Debug bound or automatic formatting of the payload.
pub struct Delivery<T> {
    value: T,
    _memory: Permit,
}
impl<T> Delivery<T> {
    pub fn value(&self) -> &T {
        &self.value
    }
    pub(super) fn into_parts(self) -> (T, Permit) {
        (self.value, self._memory)
    }
}
impl<T> fmt::Debug for Delivery<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Delivery { payload: <redacted> }")
    }
}

/// Failed sends return ownership without invoking payload formatting or dropping
/// it under an internal lock. The caller chooses bounded retry/drop policy.
pub struct SendError<T> {
    pub kind: RuntimeError,
    pub value: T,
}
impl<T> fmt::Debug for SendError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendError")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

pub struct Sender<T> {
    shared: Arc<Shared<T>>,
}
pub struct Receiver<T> {
    shared: Arc<Shared<T>>,
}

/// One receiver, at most 64 explicitly cloned sender handles, 1..4096 slots.
/// Fixed queue allocation is conservatively charged before reservation.
pub fn channel<T>(
    capacity: usize,
    budget: Budget,
) -> Result<(Sender<T>, Receiver<T>), RuntimeError> {
    if capacity == 0 || capacity > 4096 {
        return Err(RuntimeError::InvalidPolicy);
    }
    let bytes = memory_size::<Queued<T>>(capacity, memory_size::<Shared<T>>(1, 0)?)?;
    let allocation = budget.reserve(Quota::one(Resource::Memory, bytes))?;
    let mut queue = VecDeque::new();
    queue
        .try_reserve_exact(capacity)
        .map_err(|_| RuntimeError::Limit)?;
    let shared = Arc::new(Shared {
        state: Mutex::new(State {
            queue,
            closed: false,
            senders: 1,
            receiver: None,
            send_waiters: Vec::new(),
        }),
        changed: Condvar::new(),
        capacity,
        budget,
        _allocation: allocation,
    });
    Ok((
        Sender {
            shared: shared.clone(),
        },
        Receiver { shared },
    ))
}

impl<T> Sender<T> {
    pub fn try_clone(&self) -> Result<Self, RuntimeError> {
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| RuntimeError::Poisoned)?;
        if state.closed {
            return Err(RuntimeError::Closed);
        }
        if state.senders == 64 {
            return Err(RuntimeError::Limit);
        }
        state.senders += 1;
        Ok(Self {
            shared: self.shared.clone(),
        })
    }
    /// extra_heap must cover payload-owned heap capacity, not only its length.
    /// Rust callers remain responsible for charging any separate allocations.
    pub fn try_send(&self, value: T, extra_heap: u64) -> Result<(), SendError<T>> {
        self.try_send_scoped(value, extra_heap, &self.shared.budget)
    }
    pub fn try_send_scoped(
        &self,
        value: T,
        extra_heap: u64,
        scope: &Budget,
    ) -> Result<(), SendError<T>> {
        let result = (|| {
            if !scope.is_within(&self.shared.budget) {
                return Err(RuntimeError::WrongBudget);
            }
            let memory = scope.reserve(Quota::one(
                Resource::Memory,
                memory_size::<Delivery<T>>(1, extra_heap)?,
            ))?;
            let slot = scope.reserve(Quota::one(Resource::QueueSlots, 1))?;
            let state = self
                .shared
                .state
                .lock()
                .map_err(|_| RuntimeError::Poisoned)?;
            if state.closed {
                return Err(RuntimeError::Closed);
            }
            if state.queue.len() == self.shared.capacity {
                return Err(RuntimeError::Full);
            }
            Ok((memory, slot, state))
        })();
        match result {
            Err(kind) => Err(SendError { kind, value }),
            Ok((memory, slot, mut state)) => {
                state.queue.push_back(Queued {
                    message: Delivery {
                        value,
                        _memory: memory,
                    },
                    _slot: slot,
                });
                let wake = state.receiver.take();
                drop(state);
                self.shared.changed.notify_one();
                wake_outside_lock(wake);
                Ok(())
            }
        }
    }
    /// Waits asynchronously for space and a reservation, returning a future.
    /// At most `SEND_WAITERS_MAX` senders wait at once; extras displace the
    /// oldest waiter. The future reserves budget only while a slot is free, so a
    /// pending send holds no permits.
    pub fn send(&self, value: T, extra_heap: u64) -> SendFuture<'_, T> {
        self.send_scoped(value, extra_heap, self.shared.budget.clone())
    }
    pub fn send_scoped(&self, value: T, extra_heap: u64, scope: Budget) -> SendFuture<'_, T> {
        SendFuture {
            sender: self,
            value: Some(value),
            extra_heap,
            scope,
        }
    }
    /// Stops new sends but permits queued messages to drain.
    pub fn close(&self) -> Result<(), RuntimeError> {
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| RuntimeError::Poisoned)?;
        state.closed = true;
        let wake = state.receiver.take();
        let waiters = std::mem::take(&mut state.send_waiters);
        drop(state);
        self.shared.changed.notify_all();
        wake_outside_lock(wake);
        wake_waiters(waiters);
        Ok(())
    }
}
impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.senders -= 1;
        let wake = if state.senders == 0 {
            state.receiver.take()
        } else {
            None
        };
        // Waiters must re-poll to observe Closed when the last sender leaves.
        let waiters = std::mem::take(&mut state.send_waiters);
        drop(state);
        self.shared.changed.notify_all();
        wake_outside_lock(wake);
        wake_waiters(waiters);
    }
}

/// Future produced by [`Sender::send`]. Bounded memory: a pending send holds no
/// permits and exactly one waker slot, and it never formats or drops the payload
/// while holding the channel lock.
pub struct SendFuture<'a, T> {
    sender: &'a Sender<T>,
    value: Option<T>,
    extra_heap: u64,
    scope: Budget,
}
// The payload is only moved in and out; the future never relies on pinning it,
// so it is safe to treat `SendFuture` as movable regardless of `T`.
impl<T> Unpin for SendFuture<'_, T> {}
impl<T> Future for SendFuture<'_, T> {
    type Output = Result<(), SendError<T>>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let value = this
            .value
            .take()
            .expect("SendFuture polled after completion");
        let prepared: Result<(Permit, Permit), RuntimeError> =
            if this.scope.is_within(&this.sender.shared.budget) {
                (|| {
                    let bytes = memory_size::<Delivery<T>>(1, this.extra_heap)?;
                    let memory = this.scope.reserve(Quota::one(Resource::Memory, bytes))?;
                    let slot = this.scope.reserve(Quota::one(Resource::QueueSlots, 1))?;
                    Ok((memory, slot))
                })()
            } else {
                Err(RuntimeError::WrongBudget)
            };
        let (memory, slot) = match prepared {
            Ok(parts) => parts,
            Err(kind) => return Poll::Ready(Err(SendError { kind, value })),
        };
        let mut state = match this.sender.shared.state.lock() {
            Ok(state) => state,
            Err(_) => {
                return Poll::Ready(Err(SendError {
                    kind: RuntimeError::Poisoned,
                    value,
                }));
            }
        };
        if state.closed || state.senders == 0 {
            drop(state);
            return Poll::Ready(Err(SendError {
                kind: RuntimeError::Closed,
                value,
            }));
        }
        if state.queue.len() == this.sender.shared.capacity {
            let displaced = if state.send_waiters.len() >= SEND_WAITERS_MAX {
                Some(state.send_waiters.remove(0))
            } else {
                None
            };
            state.send_waiters.push(cx.waker().clone());
            drop(state);
            // `memory` and `slot` are refunded here: a pending send holds nothing.
            wake_outside_lock(displaced);
            this.value = Some(value);
            return Poll::Pending;
        }
        state.queue.push_back(Queued {
            message: Delivery {
                value,
                _memory: memory,
            },
            _slot: slot,
        });
        let wake = state.receiver.take();
        drop(state);
        this.sender.shared.changed.notify_one();
        wake_outside_lock(wake);
        Poll::Ready(Ok(()))
    }
}

impl<T> Receiver<T> {
    /// None means temporarily empty, not EOF. Closed/drained is an error.
    pub fn try_recv(&mut self) -> Result<Option<Delivery<T>>, RuntimeError> {
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| RuntimeError::Poisoned)?;
        let item = state.queue.pop_front();
        let closed = state.closed || state.senders == 0;
        let waiters = if item.is_some() || closed {
            std::mem::take(&mut state.send_waiters)
        } else {
            Vec::new()
        };
        drop(state);
        wake_waiters(waiters);
        if let Some(item) = item {
            Ok(Some(item.message))
        } else if closed {
            Err(RuntimeError::Closed)
        } else {
            Ok(None)
        }
    }
    pub fn recv(&mut self) -> Receive<'_, T> {
        Receive { receiver: self }
    }
    pub(super) fn blocking_recv(&mut self) -> Result<Delivery<T>, RuntimeError> {
        let state = self
            .shared
            .state
            .lock()
            .map_err(|_| RuntimeError::Poisoned)?;
        let mut state = self
            .shared
            .changed
            .wait_while(state, |state| {
                state.queue.is_empty() && !state.closed && state.senders != 0
            })
            .map_err(|_| RuntimeError::Poisoned)?;
        let item = state.queue.pop_front();
        let waiters = std::mem::take(&mut state.send_waiters);
        drop(state);
        wake_waiters(waiters);
        item.map(|item| item.message).ok_or(RuntimeError::Closed)
    }
}
pub struct Receive<'a, T> {
    receiver: &'a mut Receiver<T>,
}
impl<T> Future for Receive<'_, T> {
    type Output = Result<Delivery<T>, RuntimeError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let waker = cx.waker().clone();
        let mut state = match self.receiver.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(RuntimeError::Poisoned)),
        };
        if let Some(item) = state.queue.pop_front() {
            let waiters = std::mem::take(&mut state.send_waiters);
            drop(state);
            wake_waiters(waiters);
            return Poll::Ready(Ok(item.message));
        }
        if state.closed || state.senders == 0 {
            let waiters = std::mem::take(&mut state.send_waiters);
            drop(state);
            wake_waiters(waiters);
            return Poll::Ready(Err(RuntimeError::Closed));
        }
        let old = state.receiver.replace(waker);
        drop(state);
        drop(old);
        Poll::Pending
    }
}
impl<T> Drop for Receive<'_, T> {
    fn drop(&mut self) {
        let old = self
            .receiver
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .receiver
            .take();
        drop(old);
    }
}
impl<T> Drop for Receiver<T> {
    fn drop(&mut self) {
        let mut state = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        state.closed = true;
        let queue = std::mem::take(&mut state.queue);
        let old = state.receiver.take();
        let waiters = std::mem::take(&mut state.send_waiters);
        drop(state);
        self.shared.changed.notify_all();
        drop(old);
        drop(queue);
        wake_waiters(waiters);
    }
}
