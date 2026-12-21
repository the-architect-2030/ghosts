//! Hierarchical admission budgets and monotonic token buckets. Accounting units
//! are declared by trusted callers: this is not an allocator/plugin sandbox.
use crate::time::Monotonic;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

/// Finite dimensions, not peer/session labels. Work counts outstanding CPU jobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum Resource {
    Memory,
    QueueSlots,
    Tasks,
    Timers,
    Work,
    Threads,
}
pub const RESOURCE_COUNT: usize = 6;

/// Six explicit quantities; memory is bytes, other dimensions are counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota([u64; RESOURCE_COUNT]);
impl Quota {
    pub const ZERO: Self = Self([0; RESOURCE_COUNT]);
    pub const fn new(
        memory: u64,
        queue: u64,
        tasks: u64,
        timers: u64,
        work: u64,
        threads: u64,
    ) -> Self {
        Self([memory, queue, tasks, timers, work, threads])
    }
    pub fn one(resource: Resource, amount: u64) -> Self {
        let mut values = [0; RESOURCE_COUNT];
        values[resource as usize] = amount;
        Self(values)
    }
    pub const fn get(self, resource: Resource) -> u64 {
        self.0[resource as usize]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetError {
    InvalidPolicy,
    ScopeLimit,
    DepthLimit,
    Exhausted(Resource),
    Poisoned,
    Overflow,
    ClockRegression,
}
impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "budget error: {self:?}")
    }
}
impl std::error::Error for BudgetError {}

struct Registry {
    active: AtomicUsize,
    maximum: usize,
    failed: AtomicBool,
    gate: Mutex<()>,
}
struct Node {
    limit: Quota,
    used: Mutex<Quota>,
    parent: Option<Arc<Node>>,
    registry: Arc<Registry>,
    depth: usize,
}
impl Drop for Node {
    fn drop(&mut self) {
        self.registry.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// A cheap clone of one scope. Child nodes are bounded and hold their ancestors
/// alive; no identity strings/maps or implicit per-peer registry growth.
#[derive(Clone)]
pub struct Budget {
    node: Arc<Node>,
}
impl fmt::Debug for Budget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Budget")
            .field("depth", &self.node.depth)
            .finish_non_exhaustive()
    }
}

impl Budget {
    /// Creates a root, bounded to at most 1024 live scope nodes and depth eight.
    pub fn root(limit: Quota, maximum_scopes: usize) -> Result<Self, BudgetError> {
        if maximum_scopes == 0 || maximum_scopes > 1024 {
            return Err(BudgetError::InvalidPolicy);
        }
        let registry = Arc::new(Registry {
            active: AtomicUsize::new(1),
            maximum: maximum_scopes,
            failed: AtomicBool::new(false),
            gate: Mutex::new(()),
        });
        Ok(Self {
            node: Arc::new(Node {
                limit,
                used: Mutex::new(Quota::ZERO),
                parent: None,
                registry,
                depth: 1,
            }),
        })
    }
    /// Registers a peer/session/service scope. Failed admission changes no usage.
    pub fn child(&self, limit: Quota) -> Result<Self, BudgetError> {
        if self.node.depth >= 8 {
            return Err(BudgetError::DepthLimit);
        }
        let registry = &self.node.registry;
        let _gate = registry.gate.lock().map_err(|_| BudgetError::Poisoned)?;
        if registry.failed.load(Ordering::Acquire) {
            return Err(BudgetError::Poisoned);
        }
        if registry.active.load(Ordering::Acquire) >= registry.maximum {
            return Err(BudgetError::ScopeLimit);
        }
        // Registration is serialized by gate; concurrent node drops only lower
        // the count, so this cannot exceed the checked maximum or overflow.
        registry.active.fetch_add(1, Ordering::AcqRel);
        Ok(Self {
            node: Arc::new(Node {
                limit,
                used: Mutex::new(Quota::ZERO),
                parent: Some(self.node.clone()),
                registry: registry.clone(),
                depth: self.node.depth + 1,
            }),
        })
    }
    pub fn scope_count(&self) -> usize {
        self.node.registry.active.load(Ordering::Acquire)
    }
    /// Prevents accidentally charging an unrelated root instead of an enclosing
    /// global budget. No peer/session identity is stored or disclosed.
    pub fn is_within(&self, ancestor: &Self) -> bool {
        let mut node = Some(self.node.clone());
        while let Some(current) = node {
            if Arc::ptr_eq(&current, &ancestor.node) {
                return true;
            }
            node = current.parent.clone();
        }
        false
    }
    /// Atomically reserves every dimension at all ancestors (global/peer/session).
    /// A permit refunds exactly once on drop, including unwind/cancellation.
    pub fn reserve(&self, amount: Quota) -> Result<Permit, BudgetError> {
        // Fixed inline path: even zero/rejected reservations must not allocate
        // a request-sized bookkeeping vector before admission.
        let mut path: [Option<Arc<Node>>; 8] = std::array::from_fn(|_| None);
        let mut index = self.node.depth;
        let mut node = Some(self.node.clone());
        while let Some(current) = node {
            node = current.parent.clone();
            index -= 1;
            path[index] = Some(current);
        }
        let registry = self.node.registry.clone();
        let _gate = registry.gate.lock().map_err(|_| BudgetError::Poisoned)?;
        if registry.failed.load(Ordering::Acquire) {
            return Err(BudgetError::Poisoned);
        }
        // No callbacks/user values under this narrow accounting transaction lock.
        for node in path.iter().flatten() {
            let used = node.used.lock().map_err(|_| BudgetError::Poisoned)?;
            for resource in [
                Resource::Memory,
                Resource::QueueSlots,
                Resource::Tasks,
                Resource::Timers,
                Resource::Work,
                Resource::Threads,
            ] {
                let available = node
                    .limit
                    .get(resource)
                    .checked_sub(used.get(resource))
                    .ok_or(BudgetError::Poisoned)?;
                if amount.get(resource) > available {
                    return Err(BudgetError::Exhausted(resource));
                }
            }
        }
        for node in path.iter().flatten() {
            let mut used = node.used.lock().map_err(|_| BudgetError::Poisoned)?;
            for index in 0..RESOURCE_COUNT {
                used.0[index] += amount.0[index];
            }
        }
        drop(_gate);
        Ok(Permit {
            path,
            amount,
            registry,
        })
    }
    pub fn usage(&self) -> Result<Quota, BudgetError> {
        let _gate = self
            .node
            .registry
            .gate
            .lock()
            .map_err(|_| BudgetError::Poisoned)?;
        if self.node.registry.failed.load(Ordering::Acquire) {
            return Err(BudgetError::Poisoned);
        }
        self.node
            .used
            .lock()
            .map(|used| *used)
            .map_err(|_| BudgetError::Poisoned)
    }
}

/// Non-cloneable reservation. Forgetting one leaks quota (fails closed), not
/// capacity. This does not erase or automatically charge arbitrary allocations.
#[must_use]
pub struct Permit {
    path: [Option<Arc<Node>>; 8],
    amount: Quota,
    registry: Arc<Registry>,
}
impl Permit {
    pub fn amount(&self) -> Quota {
        self.amount
    }
}
impl fmt::Debug for Permit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Permit")
            .field("amount", &self.amount)
            .finish_non_exhaustive()
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        let _gate = self.registry.gate.lock().unwrap_or_else(|poison| {
            self.registry.failed.store(true, Ordering::Release);
            poison.into_inner()
        });
        for node in self.path.iter().flatten() {
            let mut used = node.used.lock().unwrap_or_else(|poison| {
                self.registry.failed.store(true, Ordering::Release);
                poison.into_inner()
            });
            for index in 0..RESOURCE_COUNT {
                if let Some(remaining) = used.0[index].checked_sub(self.amount.0[index]) {
                    used.0[index] = remaining;
                } else {
                    self.registry.failed.store(true, Ordering::Release);
                }
            }
        }
    }
}

/// Work/rate tokens are separate from refundable concurrency reservations.
/// Caller supplies a single monotonic domain; wall-clock jumps do not refill it.
#[derive(Debug)]
pub struct TokenBucket {
    capacity: u64,
    rate: u64,
    available: u64,
    remainder: u128,
    last: Monotonic,
}
impl TokenBucket {
    pub fn new(capacity: u64, tokens_per_second: u64, now: Monotonic) -> Result<Self, BudgetError> {
        if capacity == 0 || tokens_per_second == 0 {
            return Err(BudgetError::InvalidPolicy);
        }
        Ok(Self {
            capacity,
            rate: tokens_per_second,
            available: capacity,
            remainder: 0,
            last: now,
        })
    }
    /// Failed quota requests may refill/advance the clock watermark, but consume
    /// no tokens. Invalid oversize/regressing requests change no state.
    pub fn take(&mut self, amount: u64, now: Monotonic) -> Result<(), BudgetError> {
        if now < self.last {
            return Err(BudgetError::ClockRegression);
        }
        if amount > self.capacity {
            return Err(BudgetError::Exhausted(Resource::Work));
        }
        let elapsed = now
            .elapsed_since(self.last)
            .map_err(|_| BudgetError::ClockRegression)?
            .as_micros();
        let credit = elapsed
            .checked_mul(u128::from(self.rate))
            .and_then(|value| value.checked_add(self.remainder))
            .ok_or(BudgetError::Overflow)?;
        let tokens = u128::from(self.available) + credit / 1_000_000;
        self.available = tokens.min(u128::from(self.capacity)) as u64;
        self.remainder = if tokens >= u128::from(self.capacity) {
            0
        } else {
            credit % 1_000_000
        };
        self.last = now;
        if amount > self.available {
            return Err(BudgetError::Exhausted(Resource::Work));
        }
        self.available -= amount;
        Ok(())
    }
    pub fn available(&self) -> u64 {
        self.available
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn poisoned_accounting_fails_closed_but_drop_still_refunds() {
        let budget = Budget::root(Quota::one(Resource::Memory, 10), 2).unwrap();
        let permit = budget.reserve(Quota::one(Resource::Memory, 3)).unwrap();
        let registry = budget.node.registry.clone();
        let _ = std::thread::spawn(move || {
            let _guard = registry.gate.lock().unwrap();
            panic!("synthetic poison");
        })
        .join();
        assert_eq!(budget.usage(), Err(BudgetError::Poisoned));
        assert!(matches!(
            budget.reserve(Quota::ZERO),
            Err(BudgetError::Poisoned)
        ));
        assert!(matches!(
            budget.child(Quota::ZERO),
            Err(BudgetError::Poisoned)
        ));
        drop(permit);
        assert_eq!(*budget.node.used.lock().unwrap(), Quota::ZERO);
    }
}
