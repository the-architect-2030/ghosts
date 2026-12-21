//! Autonomous event-loop driver tying the executor to the I/O reactor.
//!
//! [`Driver`] owns an [`Executor`] and a [`Reactor`] and repeatedly performs one
//! bounded round: block in the OS selector, wake the tasks whose sources became
//! ready, then drive the executor's ready queue. It never busy-loops: each round
//! blocks in the selector for at most the caller's timeout, and
//! [`run_until_idle`](Driver::run_until_idle) stops after a bounded number of
//! rounds or once no tasks remain.

use super::{Executor, Reactor, ReactorHandle, RunReport};
use std::io;
use std::time::Duration;

/// Aggregated, finite results of a driven event loop.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DriverReport {
    /// Selector waits performed.
    pub rounds: usize,
    /// Source readiness events observed across all waits.
    pub events: usize,
    /// Futures polled across all rounds.
    pub polls: usize,
    /// Tasks that completed successfully.
    pub completed: usize,
    /// Tasks that failed or panicked.
    pub failed: usize,
    /// Tasks cancelled.
    pub cancelled: usize,
    /// Tasks still pending after the last round.
    pub pending: usize,
}

/// Event-loop owner. Kept `!Send`-agnostic: it borrows nothing, but the executor
/// it owns determines whether it may move between threads.
pub struct Driver {
    executor: Executor,
    reactor: Reactor,
}

impl Driver {
    /// Combine an executor and a reactor into a driver.
    pub fn new(executor: Executor, reactor: Reactor) -> Self {
        Self { executor, reactor }
    }

    /// Cloneable handle for registering sources from tasks or other threads.
    pub fn handle(&self) -> ReactorHandle {
        self.reactor.handle()
    }

    /// The executor, for spawning tasks.
    pub fn executor_mut(&mut self) -> &mut Executor {
        &mut self.executor
    }

    /// Read-only access to the executor.
    pub fn executor(&self) -> &Executor {
        &self.executor
    }

    /// One round: wait for readiness (bounded by `timeout`), then poll ready
    /// tasks with an explicit poll budget.
    pub fn run_once(
        &mut self,
        timeout: Option<Duration>,
        max_polls: usize,
    ) -> io::Result<RunReport> {
        self.reactor.wait(timeout)?;
        Ok(self.executor.run_ready(max_polls))
    }

    /// Drive the loop for at most `max_rounds` rounds, waking up no more often
    /// than `idle_timeout` when there is no I/O. Stops early once no tasks remain.
    pub fn run_until_idle(
        &mut self,
        idle_timeout: Duration,
        max_rounds: usize,
        max_polls: usize,
    ) -> io::Result<DriverReport> {
        let mut total = DriverReport::default();
        if self.executor.pending() == 0 {
            return Ok(total);
        }
        for _ in 0..max_rounds {
            let events = self.reactor.wait(Some(idle_timeout))?;
            let report = self.executor.run_ready(max_polls);
            total.rounds += 1;
            total.events += events;
            total.polls += report.polls;
            total.completed += report.completed;
            total.failed += report.failed;
            total.cancelled += report.cancelled;
            total.pending = report.pending;
            if report.pending == 0 {
                break;
            }
        }
        Ok(total)
    }

    /// Stop admitting new tasks; existing tasks may still be driven to drain.
    pub fn shutdown(&mut self) {
        self.executor.close();
    }

    /// Cancel and drop all pending tasks, refunding their leases.
    pub fn abort_all(&mut self) {
        self.executor.abort_all();
    }
}
