use super::{Notify, RuntimeError, memory_size};
use crate::limits::{Budget, Permit, Quota};
use crate::telemetry::{Counters, Metric};
use std::fmt;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU8, Ordering},
};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskFailure {
    Rejected,
    Io,
    InvalidState,
    Cancelled,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TaskStatus {
    Pending,
    Completed,
    Failed,
    Panicked,
    Cancelled,
}

struct Control {
    ready: AtomicBool,
    alive: AtomicBool,
    cancel: AtomicBool,
    status: AtomicU8,
    notify: Arc<Notify>,
    _memory: Permit,
}
impl Wake for Control {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if self.alive.load(Ordering::Acquire) {
            self.ready.store(true, Ordering::Release);
            self.notify.signal();
        }
    }
}
#[derive(Clone)]
pub struct TaskHandle {
    control: Arc<Control>,
}
impl TaskHandle {
    /// Cooperative: an in-progress poll cannot be interrupted. A Ready result
    /// wins over cancellation requested during that poll.
    pub fn cancel(&self) {
        if self.control.alive.load(Ordering::Acquire) {
            self.control.cancel.store(true, Ordering::Release);
            self.control.wake_by_ref();
        }
    }
    pub fn status(&self) -> TaskStatus {
        match self.control.status.load(Ordering::Acquire) {
            0 => TaskStatus::Pending,
            1 => TaskStatus::Completed,
            2 => TaskStatus::Failed,
            4 => TaskStatus::Cancelled,
            _ => TaskStatus::Panicked,
        }
    }
}
impl fmt::Debug for TaskHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TaskHandle")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}
type TaskFuture = Pin<Box<dyn Future<Output = Result<(), TaskFailure>> + Send + 'static>>;
struct Task {
    future: Option<TaskFuture>,
    control: Arc<Control>,
    _permit: Permit,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunReport {
    pub polls: usize,
    pub completed: usize,
    pub failed: usize,
    pub cancelled: usize,
    pub pending: usize,
    pub runnable: bool,
}

/// Owner-driven, single-poller executor. Wakes use flags, never an unbounded
/// event queue. run_ready has an explicit work limit and round-robin fairness.
/// I/O readiness is supplied by [`Reactor`](super::Reactor) via
/// [`Driver`](super::Driver); this executor never touches sockets itself.
pub struct Executor {
    tasks: Vec<Option<Task>>,
    budget: Budget,
    _allocation: Permit,
    notify: Arc<Notify>,
    next: usize,
    accepting: bool,
    pub counters: Counters,
}
impl Executor {
    pub fn new(capacity: usize, budget: Budget) -> Result<Self, RuntimeError> {
        if capacity == 0 || capacity > 1024 {
            return Err(RuntimeError::InvalidPolicy);
        }
        let allocation = budget.reserve(Quota::new(
            memory_size::<Option<Task>>(capacity, 0)?,
            0,
            0,
            0,
            0,
            0,
        ))?;
        let mut tasks = Vec::new();
        tasks
            .try_reserve_exact(capacity)
            .map_err(|_| RuntimeError::Limit)?;
        tasks.resize_with(capacity, || None);
        Ok(Self {
            tasks,
            budget,
            _allocation: allocation,
            notify: Arc::new(Notify::default()),
            next: 0,
            accepting: true,
            counters: Counters::default(),
        })
    }
    pub fn spawn<F>(&mut self, extra_heap: u64, future: F) -> Result<TaskHandle, RuntimeError>
    where
        F: Future<Output = Result<(), TaskFailure>> + Send + 'static,
    {
        self.spawn_scoped(&self.budget.clone(), extra_heap, future)
    }
    pub fn spawn_scoped<F>(
        &mut self,
        scope: &Budget,
        extra_heap: u64,
        future: F,
    ) -> Result<TaskHandle, RuntimeError>
    where
        F: Future<Output = Result<(), TaskFailure>> + Send + 'static,
    {
        if !self.accepting {
            return Err(RuntimeError::Closed);
        }
        if !scope.is_within(&self.budget) {
            return Err(RuntimeError::WrongBudget);
        }
        let index = self
            .tasks
            .iter()
            .position(Option::is_none)
            .ok_or(RuntimeError::Full)?;
        let memory = memory_size::<F>(1, extra_heap)?;
        let permit = scope.reserve(Quota::new(memory, 0, 1, 0, 0, 0))?;
        let control_memory =
            scope.reserve(Quota::new(memory_size::<Control>(1, 0)?, 0, 0, 0, 0, 0))?;
        let control = Arc::new(Control {
            ready: AtomicBool::new(true),
            alive: AtomicBool::new(true),
            cancel: AtomicBool::new(false),
            status: AtomicU8::new(TaskStatus::Pending as u8),
            notify: self.notify.clone(),
            _memory: control_memory,
        });
        self.tasks[index] = Some(Task {
            future: Some(Box::pin(future)),
            control: control.clone(),
            _permit: permit,
        });
        self.notify.signal();
        Ok(TaskHandle { control })
    }
    /// No locks are held across Future::poll. At most max_polls actions are
    /// performed, including cancellations, with a hard cap of 4096 actions.
    /// Self-waking tasks cannot trap this call (poll itself must be nonblocking).
    pub fn run_ready(&mut self, max_polls: usize) -> RunReport {
        let mut report = RunReport::default();
        for _ in 0..max_polls.min(4096) {
            let index = (0..self.tasks.len())
                .map(|offset| (self.next + offset) % self.tasks.len())
                .find(|index| {
                    self.tasks[*index]
                        .as_ref()
                        .is_some_and(|task| task.control.ready.load(Ordering::Acquire))
                });
            let Some(index) = index else {
                break;
            };
            self.next = (index + 1) % self.tasks.len();
            let mut task = self.tasks[index]
                .take()
                .expect("selected occupied task slot");
            // RMW acquire pairs with the most recent wake's release. A plain
            // store could lose cancellation/data visibility between the scan
            // and clearing the flag. Later wakes remain set for the next poll.
            task.control.ready.swap(false, Ordering::AcqRel);
            report.polls += 1;
            let status = if task.control.cancel.load(Ordering::Acquire) {
                Some(TaskStatus::Cancelled)
            } else {
                let waker = Waker::from(task.control.clone());
                let mut cx = Context::from_waker(&waker);
                match catch_unwind(AssertUnwindSafe(|| {
                    task.future
                        .as_mut()
                        .expect("live future")
                        .as_mut()
                        .poll(&mut cx)
                })) {
                    Ok(Poll::Pending) => None,
                    Ok(Poll::Ready(Ok(()))) => Some(TaskStatus::Completed),
                    Ok(Poll::Ready(Err(TaskFailure::Cancelled))) => Some(TaskStatus::Cancelled),
                    Ok(Poll::Ready(Err(_))) => Some(TaskStatus::Failed),
                    Err(_) => Some(TaskStatus::Panicked),
                }
            };
            if let Some(status) = status {
                match self.finish(task, status) {
                    TaskStatus::Completed => report.completed += 1,
                    TaskStatus::Cancelled => report.cancelled += 1,
                    _ => report.failed += 1,
                }
            } else {
                self.tasks[index] = Some(task);
            }
        }
        report.pending = self.tasks.iter().flatten().count();
        report.runnable = self
            .tasks
            .iter()
            .flatten()
            .any(|task| task.control.ready.load(Ordering::Acquire));
        report
    }
    fn finish(&self, mut task: Task, mut status: TaskStatus) -> TaskStatus {
        task.control.alive.store(false, Ordering::Release);
        let future = task.future.take();
        if catch_unwind(AssertUnwindSafe(|| drop(future))).is_err() {
            status = TaskStatus::Panicked;
        }
        task.control.status.store(status as u8, Ordering::Release);
        let metric = match status {
            TaskStatus::Completed => Metric::TasksCompleted,
            TaskStatus::Cancelled => Metric::TasksCancelled,
            _ => Metric::TasksFailed,
        };
        let _ = self.counters.add(metric, 1);
        status
    }
    /// Stop admission, let existing tasks continue, then the owner drives/drains.
    pub fn close(&mut self) {
        self.accepting = false;
    }
    /// Number of live tasks (pending, not yet finished).
    pub fn pending(&self) -> usize {
        self.tasks.iter().flatten().count()
    }
    /// Cancels/drops all tasks now, including pending sleepers/receivers, refunding
    /// their leases. Trusted Future destructors must not block indefinitely.
    pub fn abort_all(&mut self) {
        self.accepting = false;
        for index in 0..self.tasks.len() {
            if let Some(task) = self.tasks[index].take() {
                self.finish(task, TaskStatus::Cancelled);
            }
        }
    }
    /// Optional bounded real-time idle wait. Call run_ready before waiting; wake
    /// flags persist and condvar notification is retained across wait races.
    pub fn wait_for_wake(&self, timeout: Duration) -> Result<bool, RuntimeError> {
        self.notify.wait(timeout)
    }
}
impl Drop for Executor {
    fn drop(&mut self) {
        self.abort_all();
    }
}
