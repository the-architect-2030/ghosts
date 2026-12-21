use super::{Receiver, RuntimeError, Sender, TaskFailure, TaskStatus, channel, memory_size};
use crate::limits::{Budget, Permit, Quota};
use crate::telemetry::{Counters, Metric};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU8, Ordering},
};
use std::thread::{self, JoinHandle};

/// Jobs must finish or periodically check this flag. Rust cannot forcibly kill a
/// blocked/noncooperative thread. Shutdown/Drop joins rather than detaches it.
#[derive(Clone)]
pub struct Cancellation(Arc<AtomicBool>);
impl Cancellation {
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PoolConfig {
    pub threads: usize,
    pub queue: usize,
    pub stack_bytes: usize,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shutdown {
    Drain,
    Cancel,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolReport {
    pub completed: u64,
    pub failed: u64,
    pub cancelled: u64,
    pub worker_panics: usize,
}
struct JobControl {
    status: AtomicU8,
    _memory: Permit,
}
#[derive(Clone)]
pub struct JobHandle {
    control: Arc<JobControl>,
}
impl JobHandle {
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
impl fmt::Debug for JobHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobHandle")
            .field("status", &self.status())
            .finish_non_exhaustive()
    }
}
type Work = Box<dyn FnOnce(Cancellation) -> Result<(), TaskFailure> + Send + 'static>;
struct Job {
    work: Option<Work>,
    control: Arc<JobControl>,
    _work: Permit,
    _closure_memory: Permit,
    counters: Arc<Counters>,
}
impl Job {
    fn run(mut self, cancellation: Cancellation) {
        if cancellation.is_cancelled() {
            return;
        }
        let work = self.work.take().expect("queued job owns its closure");
        let status = match catch_unwind(AssertUnwindSafe(|| work(cancellation))) {
            Ok(Ok(())) => TaskStatus::Completed,
            Ok(Err(TaskFailure::Cancelled)) => TaskStatus::Cancelled,
            Ok(Err(_)) => TaskStatus::Failed,
            Err(_) => TaskStatus::Panicked,
        };
        self.control.status.store(status as u8, Ordering::Release);
        let metric = match status {
            TaskStatus::Completed => Metric::JobsCompleted,
            TaskStatus::Cancelled => Metric::JobsCancelled,
            _ => Metric::JobsFailed,
        };
        let _ = self.counters.add(metric, 1);
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        if self
            .control
            .status
            .compare_exchange(
                TaskStatus::Pending as u8,
                TaskStatus::Cancelled as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            let _ = self.counters.add(Metric::JobsCancelled, 1);
        }
    }
}

/// Fixed bounded blocking CPU pool, separate from Future polling. std threads and
/// channels only; not a socket executor or untrusted-code execution service.
/// The owner is deliberately not Send/Sync (dropping it on one of its own jobs
/// could otherwise join the current thread); use [`BlockingPool::submitter`] to
/// obtain a sendable, cloneable [`CpuSubmitter`] handle for other threads.
///
/// ```compile_fail
/// use ghosts_i2p_core::runtime::BlockingPool;
/// fn must_be_send<T: Send>() {}
/// must_be_send::<BlockingPool>();
/// ```
pub struct BlockingPool {
    // Keep the owner on its controller thread: dropping it in one of its own
    // Send jobs could otherwise attempt to join the current worker.
    _owner: std::marker::PhantomData<std::rc::Rc<()>>,
    sender: Option<Arc<Sender<Job>>>,
    receiver: Option<Arc<Mutex<Receiver<Job>>>>,
    workers: Vec<JoinHandle<()>>,
    cancellation: Cancellation,
    faulted: Arc<AtomicBool>,
    budget: Budget,
    counters: Arc<Counters>,
    worker_panics: usize,
}
impl BlockingPool {
    pub fn new(config: PoolConfig, budget: Budget) -> Result<Self, RuntimeError> {
        if config.threads == 0
            || config.threads > 16
            || !(262_144..=8_388_608).contains(&config.stack_bytes)
        {
            return Err(RuntimeError::InvalidPolicy);
        }
        let (sender, receiver) = channel(config.queue, budget.clone())?;
        let receiver = Arc::new(Mutex::new(receiver));
        let mut pool = Self {
            _owner: std::marker::PhantomData,
            sender: Some(Arc::new(sender)),
            receiver: Some(receiver.clone()),
            workers: Vec::new(),
            cancellation: Cancellation(Arc::new(AtomicBool::new(false))),
            faulted: Arc::new(AtomicBool::new(false)),
            budget,
            counters: Arc::new(Counters::default()),
            worker_panics: 0,
        };
        for _ in 0..config.threads {
            let permit =
                pool.budget
                    .reserve(Quota::new(config.stack_bytes as u64, 0, 0, 0, 0, 1))?;
            let receiver = receiver.clone();
            let cancellation = pool.cancellation.clone();
            let faulted = pool.faulted.clone();
            let worker = thread::Builder::new()
                .name("ghosts-i2p-cpu".to_owned())
                .stack_size(config.stack_bytes)
                .spawn(move || {
                    let _permit = permit;
                    loop {
                        let delivery = match receiver.lock() {
                            Ok(mut receiver) => receiver.blocking_recv(),
                            Err(_) => Err(RuntimeError::Poisoned),
                        };
                        match delivery {
                            Ok(delivery) => {
                                let (job, _memory) = delivery.into_parts();
                                job.run(cancellation.clone());
                            }
                            Err(RuntimeError::Closed) => break,
                            Err(_) => {
                                faulted.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                })
                .map_err(|_| RuntimeError::ThreadSpawn)?;
            pool.workers.push(worker);
        }
        Ok(pool)
    }
    pub fn submit<F>(&self, extra_heap: u64, work: F) -> Result<JobHandle, RuntimeError>
    where
        F: FnOnce(Cancellation) -> Result<(), TaskFailure> + Send + 'static,
    {
        self.submit_scoped(&self.budget, extra_heap, work)
    }
    pub fn submit_scoped<F>(
        &self,
        scope: &Budget,
        extra_heap: u64,
        work: F,
    ) -> Result<JobHandle, RuntimeError>
    where
        F: FnOnce(Cancellation) -> Result<(), TaskFailure> + Send + 'static,
    {
        let sender = self.sender.as_deref().ok_or(RuntimeError::Closed)?;
        enqueue_job(
            sender,
            &self.budget,
            &self.counters,
            &self.faulted,
            scope,
            extra_heap,
            work,
        )
    }
    /// Returns a sendable, cloneable handle that submits to this pool from other
    /// threads. It borrows no pool state and outlives the owner; submissions after
    /// shutdown fail closed rather than reactivating workers.
    pub fn submitter(&self) -> Result<CpuSubmitter, RuntimeError> {
        let sender = self.sender.as_ref().ok_or(RuntimeError::Closed)?;
        Ok(CpuSubmitter {
            sender: Arc::clone(sender),
            budget: self.budget.clone(),
            counters: Arc::clone(&self.counters),
            faulted: Arc::clone(&self.faulted),
        })
    }
    /// Drain executes queued jobs; Cancel drops queued jobs and asks active ones
    /// to cooperate. Both modes join every worker. No bounded latency guarantee
    /// is possible for a job that blocks/ignores its cancellation contract.
    pub fn shutdown(&mut self, mode: Shutdown) -> PoolReport {
        if mode == Shutdown::Cancel {
            self.cancellation.0.store(true, Ordering::Release);
        }
        if let Some(sender) = self.sender.take() {
            let _ = sender.close();
        }
        for worker in self.workers.drain(..) {
            if worker.join().is_err() {
                self.worker_panics += 1;
            }
        }
        self.receiver.take();
        let snapshot = self.counters.snapshot();
        PoolReport {
            completed: snapshot.get(Metric::JobsCompleted),
            failed: snapshot.get(Metric::JobsFailed),
            cancelled: snapshot.get(Metric::JobsCancelled),
            worker_panics: self.worker_panics,
        }
    }
}
impl Drop for BlockingPool {
    fn drop(&mut self) {
        self.shutdown(Shutdown::Cancel);
    }
}

/// Shared admission path used by both the owner and [`CpuSubmitter`].
fn enqueue_job<F>(
    sender: &Sender<Job>,
    budget: &Budget,
    counters: &Arc<Counters>,
    faulted: &AtomicBool,
    scope: &Budget,
    extra_heap: u64,
    work: F,
) -> Result<JobHandle, RuntimeError>
where
    F: FnOnce(Cancellation) -> Result<(), TaskFailure> + Send + 'static,
{
    if !scope.is_within(budget) {
        return Err(RuntimeError::WrongBudget);
    }
    if faulted.load(Ordering::Acquire) {
        return Err(RuntimeError::Poisoned);
    }
    let permit = scope.reserve(Quota::new(0, 0, 0, 0, 1, 0))?;
    let closure_memory =
        scope.reserve(Quota::new(memory_size::<F>(1, extra_heap)?, 0, 0, 0, 0, 0))?;
    let memory = scope.reserve(Quota::new(memory_size::<JobControl>(1, 0)?, 0, 0, 0, 0, 0))?;
    let control = Arc::new(JobControl {
        status: AtomicU8::new(TaskStatus::Pending as u8),
        _memory: memory,
    });
    let job = Job {
        work: Some(Box::new(work)),
        control: control.clone(),
        _work: permit,
        _closure_memory: closure_memory,
        counters: Arc::clone(counters),
    };
    sender.try_send_scoped(job, 0, scope).map_err(|error| {
        // Rejected admission is not a cancelled *accepted* job.
        error
            .value
            .control
            .status
            .store(TaskStatus::Cancelled as u8, Ordering::Release);
        error.kind
    })?;
    Ok(JobHandle { control })
}

/// A sendable, cloneable handle for submitting CPU jobs to a [`BlockingPool`]
/// from other threads. Holds a shared sender handle plus budget/counters, so it
/// is `Send + Sync` even though the pool owner is not.
#[derive(Clone)]
pub struct CpuSubmitter {
    sender: Arc<Sender<Job>>,
    budget: Budget,
    counters: Arc<Counters>,
    faulted: Arc<AtomicBool>,
}
impl CpuSubmitter {
    pub fn submit<F>(&self, extra_heap: u64, work: F) -> Result<JobHandle, RuntimeError>
    where
        F: FnOnce(Cancellation) -> Result<(), TaskFailure> + Send + 'static,
    {
        self.submit_scoped(&self.budget, extra_heap, work)
    }
    pub fn submit_scoped<F>(
        &self,
        scope: &Budget,
        extra_heap: u64,
        work: F,
    ) -> Result<JobHandle, RuntimeError>
    where
        F: FnOnce(Cancellation) -> Result<(), TaskFailure> + Send + 'static,
    {
        enqueue_job(
            &self.sender,
            &self.budget,
            &self.counters,
            &self.faulted,
            scope,
            extra_heap,
            work,
        )
    }
}
impl fmt::Debug for CpuSubmitter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CpuSubmitter").finish_non_exhaustive()
    }
}
