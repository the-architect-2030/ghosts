use ghosts_i2p_core::limits::*;
use ghosts_i2p_core::runtime::*;
use ghosts_i2p_core::time::Monotonic;
use std::future::{pending, poll_fn};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

fn budget() -> Budget {
    Budget::root(Quota::new(64 * 1024 * 1024, 128, 128, 128, 32, 8), 64).unwrap()
}

#[test]
fn channels_bound_capacity_return_payloads_and_retain_delivery_memory() {
    let root = budget();
    let (tx, mut rx) = channel(1, root.clone()).unwrap();
    tx.try_send("UNIQUE-SECRET".to_owned(), 13).unwrap();
    let before = root.usage().unwrap();
    let error = tx.try_send("REJECTED-SECRET".to_owned(), 15).unwrap_err();
    assert_eq!(error.kind, RuntimeError::Full);
    assert!(!format!("{error:?}").contains("REJECTED-SECRET"));
    assert_eq!(error.value, "REJECTED-SECRET");
    assert_eq!(root.usage().unwrap(), before);
    let delivery = rx.try_recv().unwrap().unwrap();
    assert_eq!(delivery.value(), "UNIQUE-SECRET");
    assert!(!format!("{delivery:?}").contains("UNIQUE-SECRET"));
    assert_eq!(root.usage().unwrap().get(Resource::QueueSlots), 0);
    tx.close().unwrap();
    assert_eq!(rx.try_recv().unwrap_err(), RuntimeError::Closed);
    drop(tx);
    drop(rx);
    assert_ne!(root.usage().unwrap().get(Resource::Memory), 0);
    drop(delivery);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn sender_counts_close_drain_and_wrong_roots_are_explicit() {
    let root = budget();
    let (tx, mut rx) = channel::<u8>(2, root.clone()).unwrap();
    let mut senders = Vec::new();
    for _ in 1..64 {
        senders.push(tx.try_clone().unwrap());
    }
    assert!(matches!(tx.try_clone(), Err(RuntimeError::Limit)));
    assert_eq!(
        tx.try_send_scoped(1, 0, &budget()).unwrap_err().kind,
        RuntimeError::WrongBudget
    );
    tx.try_send(42, 0).unwrap();
    tx.close().unwrap();
    assert_eq!(*rx.try_recv().unwrap().unwrap().value(), 42);
    assert_eq!(tx.try_send(1, 0).unwrap_err().kind, RuntimeError::Closed);
    assert_eq!(rx.try_recv().unwrap_err(), RuntimeError::Closed);
    drop(rx);
    drop(senders);
    drop(tx);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
    assert!(channel::<u8>(0, root).is_err());
}

#[test]
fn receiver_drop_runs_user_destructors_outside_channel_locks() {
    struct Payload(Option<Box<dyn FnOnce() + Send>>);
    impl Drop for Payload {
        fn drop(&mut self) {
            if let Some(callback) = self.0.take() {
                callback();
            }
        }
    }
    let root = budget();
    let (tx, rx) = channel(1, root.clone()).unwrap();
    let callback_sender = tx.try_clone().unwrap();
    let called = Arc::new(AtomicUsize::new(0));
    let observed = called.clone();
    tx.try_send(
        Payload(Some(Box::new(move || {
            callback_sender.close().unwrap();
            observed.fetch_add(1, Ordering::SeqCst);
        }))),
        128,
    )
    .unwrap();
    drop(rx);
    assert_eq!(called.load(Ordering::SeqCst), 1);
    drop(tx);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn async_receiver_wakes_and_last_sender_drop_produces_eof() {
    let root = budget();
    let (tx, mut rx) = channel::<u8>(1, root.clone()).unwrap();
    let mut executor = Executor::new(2, root.clone()).unwrap();
    let sum = Arc::new(AtomicUsize::new(0));
    let result = sum.clone();
    let handle = executor
        .spawn(0, async move {
            let message = rx.recv().await.map_err(|_| TaskFailure::InvalidState)?;
            result.store(usize::from(*message.value()), Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
    assert_eq!(executor.run_ready(8).polls, 1);
    tx.try_send(42, 0).unwrap();
    assert_eq!(executor.run_ready(8).completed, 1);
    assert_eq!(sum.load(Ordering::SeqCst), 42);
    assert_eq!(handle.status(), TaskStatus::Completed);
    let (last, mut receiver) = channel::<u8>(1, root.clone()).unwrap();
    let eof = executor
        .spawn(0, async move {
            assert_eq!(receiver.recv().await.unwrap_err(), RuntimeError::Closed);
            Ok(())
        })
        .unwrap();
    executor.run_ready(8);
    drop(last);
    assert_eq!(executor.run_ready(8).completed, 1);
    assert_eq!(eof.status(), TaskStatus::Completed);
    drop(handle);
    drop(eof);
    drop(tx);
    drop(executor);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn poll_limits_round_robin_and_cancellation_prevent_self_wake_traps() {
    let root = budget();
    let mut executor = Executor::new(2, root.clone()).unwrap();
    let spin = executor
        .spawn(
            0,
            poll_fn(|cx| {
                cx.waker().wake_by_ref();
                Poll::Pending
            }),
        )
        .unwrap();
    let done = executor.spawn(0, async { Ok(()) }).unwrap();
    assert!(matches!(
        executor.spawn(0, async { Ok(()) }),
        Err(RuntimeError::Full)
    ));
    let report = executor.run_ready(2);
    assert_eq!((report.polls, report.completed, report.pending), (2, 1, 1));
    assert!(report.runnable);
    assert_eq!(executor.run_ready(7).polls, 7);
    assert_eq!(executor.run_ready(usize::MAX).polls, 4096);
    spin.cancel();
    assert_eq!(executor.run_ready(1).cancelled, 1);
    assert_eq!(spin.status(), TaskStatus::Cancelled);
    assert_eq!(done.status(), TaskStatus::Completed);
    assert_eq!(root.usage().unwrap().get(Resource::Tasks), 0);
    executor.close();
    assert!(matches!(
        executor.spawn(0, async { Ok(()) }),
        Err(RuntimeError::Closed)
    ));
    drop(spin);
    drop(done);
    drop(executor);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn wake_storms_do_not_allocate_or_wake_reused_task_slots() {
    let root = budget();
    let mut executor = Executor::new(1, root.clone()).unwrap();
    let saved = Arc::new(Mutex::new(None::<Waker>));
    let capture = saved.clone();
    let first = executor
        .spawn(
            0,
            poll_fn(move |cx| {
                *capture.lock().unwrap() = Some(cx.waker().clone());
                Poll::Ready(Ok(()))
            }),
        )
        .unwrap();
    executor.run_ready(1);
    let active = Arc::new(Mutex::new(None::<Waker>));
    let capture = active.clone();
    let second = executor
        .spawn(
            0,
            poll_fn(move |cx| {
                *capture.lock().unwrap() = Some(cx.waker().clone());
                Poll::Pending
            }),
        )
        .unwrap();
    executor.run_ready(1);
    let before = root.usage().unwrap();
    for _ in 0..100_000 {
        active.lock().unwrap().as_ref().unwrap().wake_by_ref();
    }
    assert_eq!(root.usage().unwrap(), before);
    assert_eq!(executor.run_ready(8).polls, 1);
    for _ in 0..100_000 {
        saved.lock().unwrap().as_ref().unwrap().wake_by_ref();
    }
    assert_eq!(root.usage().unwrap(), before);
    assert_eq!(executor.run_ready(8).polls, 0);
    assert_eq!(first.status(), TaskStatus::Completed);
    second.cancel();
    executor.run_ready(1);
    drop(saved);
    drop(active);
    drop(first);
    drop(second);
    drop(executor);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn task_errors_panics_and_executor_drop_are_supervised_and_refunded() {
    let root = budget();
    let mut executor = Executor::new(3, root.clone()).unwrap();
    let failed = executor.spawn(0, async { Err(TaskFailure::Io) }).unwrap();
    let panic = executor
        .spawn(0, async {
            panic!("synthetic task panic");
        })
        .unwrap();
    let cancelled = executor.spawn(0, pending()).unwrap();
    let report = executor.run_ready(3);
    assert_eq!(report.failed, 2);
    assert_eq!(failed.status(), TaskStatus::Failed);
    assert_eq!(panic.status(), TaskStatus::Panicked);
    assert!(!executor.wait_for_wake(Duration::from_secs(86_401)).is_ok());
    drop(executor);
    assert_eq!(cancelled.status(), TaskStatus::Cancelled);
    assert_eq!(root.usage().unwrap().get(Resource::Tasks), 0);
    drop(failed);
    drop(panic);
    drop(cancelled);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn wake_before_wait_is_not_lost_and_foreign_budget_cannot_bypass_root() {
    let root = budget();
    let mut executor = Executor::new(1, root.clone()).unwrap();
    assert!(matches!(
        executor.spawn_scoped(&budget(), 0, async { Ok(()) }),
        Err(RuntimeError::WrongBudget)
    ));
    let handle = executor.spawn(0, pending()).unwrap();
    executor.run_ready(1);
    executor.wait_for_wake(Duration::ZERO).unwrap();
    let remote = handle.clone();
    std::thread::spawn(move || remote.cancel()).join().unwrap();
    assert!(executor.wait_for_wake(Duration::ZERO).unwrap());
    assert_eq!(executor.run_ready(1).cancelled, 1);
    drop(handle);
    drop(executor);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn virtual_timers_are_bounded_monotonic_cancellable_and_wake_tasks() {
    let root = budget();
    let mut timers = TimerSet::new(1, Monotonic::from_micros(0), root.clone()).unwrap();
    let timer = timers.handle();
    let mut executor = Executor::new(2, root.clone()).unwrap();
    let sleep = timer.sleep(Duration::from_secs(1)).unwrap();
    assert!(matches!(
        timer.sleep(Duration::from_secs(1)),
        Err(RuntimeError::Full)
    ));
    let task = executor
        .spawn(0, async move { sleep.await.map_err(|_| TaskFailure::Io) })
        .unwrap();
    assert_eq!(executor.run_ready(2).pending, 1);
    assert_eq!(timers.advance(Monotonic::from_micros(999_999)), Ok(0));
    assert_eq!(executor.run_ready(2).polls, 0);
    assert_eq!(timers.advance(Monotonic::from_micros(1_000_000)), Ok(1));
    assert_eq!(executor.run_ready(2).completed, 1);
    assert_eq!(task.status(), TaskStatus::Completed);
    assert_eq!(
        timers.advance(Monotonic::from_micros(0)),
        Err(RuntimeError::ClockRegression)
    );
    assert_eq!(root.usage().unwrap().get(Resource::Timers), 0);
    let sleep = timer.sleep(Duration::from_secs(1)).unwrap();
    let closed = executor
        .spawn(0, async move {
            assert_eq!(sleep.await, Err(RuntimeError::Closed));
            Ok(())
        })
        .unwrap();
    executor.run_ready(1);
    drop(timers);
    assert_eq!(executor.run_ready(2).completed, 1);
    assert!(matches!(
        timer.sleep(Duration::ZERO),
        Err(RuntimeError::Closed)
    ));
    drop(timer);
    drop(task);
    drop(closed);
    drop(executor);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn timer_drop_and_cancelled_tasks_release_registration_and_all_quotas() {
    let root = budget();
    let timers = TimerSet::new(1, Monotonic::from_micros(0), root.clone()).unwrap();
    let timer = timers.handle();
    let mut executor = Executor::new(1, root.clone()).unwrap();
    let sleep = timer.sleep(Duration::from_secs(1)).unwrap();
    let task = executor
        .spawn(0, async move { sleep.await.map_err(|_| TaskFailure::Io) })
        .unwrap();
    executor.run_ready(1);
    task.cancel();
    executor.run_ready(1);
    assert_eq!(root.usage().unwrap().get(Resource::Timers), 0);
    assert!(timer.sleep(Duration::ZERO).is_ok());
    assert!(timer.sleep(Duration::MAX).is_err());
    assert!(timer.scoped(budget()).is_err());
    drop(task);
    drop(executor);
    drop(timer);
    drop(timers);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

fn pool_config(queue: usize) -> PoolConfig {
    PoolConfig {
        threads: 1,
        queue,
        stack_bytes: 262_144,
    }
}

#[test]
fn cpu_workers_drain_isolate_job_errors_and_join_all_threads() {
    let root = budget();
    let mut pool = BlockingPool::new(pool_config(8), root.clone()).unwrap();
    let ok = pool.submit(0, |_| Ok(())).unwrap();
    let failed = pool.submit(0, |_| Err(TaskFailure::Rejected)).unwrap();
    let panic = pool.submit(0, |_| panic!("synthetic cpu panic")).unwrap();
    let report = pool.shutdown(Shutdown::Drain);
    assert_eq!(
        (report.completed, report.failed, report.worker_panics),
        (1, 2, 0)
    );
    assert_eq!(ok.status(), TaskStatus::Completed);
    assert_eq!(failed.status(), TaskStatus::Failed);
    assert_eq!(panic.status(), TaskStatus::Panicked);
    assert!(matches!(
        pool.submit(0, |_| Ok(())),
        Err(RuntimeError::Closed)
    ));
    assert_eq!(root.usage().unwrap().get(Resource::Threads), 0);
    assert_eq!(root.usage().unwrap().get(Resource::Work), 0);
    drop(ok);
    drop(failed);
    drop(panic);
    drop(pool);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn cpu_queue_full_returns_without_retrying_or_counting_unadmitted_jobs() {
    let root = budget();
    let mut pool = BlockingPool::new(pool_config(1), root.clone()).unwrap();
    let (started, wait_started) = std::sync::mpsc::sync_channel(0);
    let (release, wait_release) = std::sync::mpsc::sync_channel(0);
    let first = pool
        .submit(0, move |_| {
            started.send(()).unwrap();
            wait_release.recv_timeout(Duration::from_secs(2)).unwrap();
            Ok(())
        })
        .unwrap();
    wait_started.recv_timeout(Duration::from_secs(2)).unwrap();
    let second = pool.submit(0, |_| Ok(())).unwrap();
    assert!(matches!(
        pool.submit(0, |_| Ok(())),
        Err(RuntimeError::Full)
    ));
    release.send(()).unwrap();
    let report = pool.shutdown(Shutdown::Drain);
    assert_eq!((report.completed, report.cancelled), (2, 0));
    drop(first);
    drop(second);
    drop(pool);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn cpu_cancel_skips_queue_and_waits_for_cooperative_active_job() {
    let root = budget();
    let mut pool = BlockingPool::new(pool_config(2), root.clone()).unwrap();
    let (started, wait_started) = std::sync::mpsc::sync_channel(0);
    let first = pool
        .submit(0, move |cancel| {
            started.send(()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let (_held, never) = std::sync::mpsc::sync_channel::<()>(0);
            while !cancel.is_cancelled() {
                if Instant::now() >= deadline {
                    return Err(TaskFailure::InvalidState);
                }
                let _ = never.recv_timeout(Duration::from_millis(1));
            }
            Err(TaskFailure::Cancelled)
        })
        .unwrap();
    wait_started.recv_timeout(Duration::from_secs(2)).unwrap();
    let invoked = Arc::new(AtomicUsize::new(0));
    let observed = invoked.clone();
    let second = pool
        .submit(0, move |_| {
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();
    let report = pool.shutdown(Shutdown::Cancel);
    assert_eq!((report.cancelled, report.completed), (2, 0));
    assert_eq!(invoked.load(Ordering::SeqCst), 0);
    assert_eq!(first.status(), TaskStatus::Cancelled);
    assert_eq!(second.status(), TaskStatus::Cancelled);
    drop(first);
    drop(second);
    drop(pool);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn partial_worker_startup_failure_cancels_and_joins_prior_workers() {
    let root = Budget::root(Quota::new(8_000_000, 8, 8, 8, 8, 1), 8).unwrap();
    assert!(
        BlockingPool::new(
            PoolConfig {
                threads: 2,
                ..pool_config(2)
            },
            root.clone()
        )
        .is_err()
    );
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
    assert!(
        BlockingPool::new(
            PoolConfig {
                threads: 17,
                ..pool_config(2)
            },
            root.clone()
        )
        .is_err()
    );
    let mut pool = BlockingPool::new(pool_config(1), root.clone()).unwrap();
    assert!(matches!(
        pool.submit_scoped(&budget(), 0, |_| Ok(())),
        Err(RuntimeError::WrongBudget)
    ));
    assert!(pool.submit(u64::MAX, |_| Ok(())).is_err());
    pool.shutdown(Shutdown::Cancel);
    drop(pool);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn cancellation_racing_first_poll_is_not_lost() {
    let root = budget();
    let mut executor = Executor::new(1, root.clone()).unwrap();
    for _ in 0..128 {
        let handle = executor.spawn(0, pending()).unwrap();
        let remote = handle.clone();
        let cancelled = std::thread::spawn(move || remote.cancel());
        executor.run_ready(1);
        cancelled.join().unwrap();
        executor.run_ready(1);
        assert_eq!(handle.status(), TaskStatus::Cancelled);
    }
    drop(executor);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn completed_future_destructor_panics_are_reported_without_losing_task_quota() {
    struct DropPanic;
    impl std::future::Future for DropPanic {
        type Output = Result<(), TaskFailure>;
        fn poll(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> Poll<Self::Output> {
            Poll::Ready(Ok(()))
        }
    }
    impl Drop for DropPanic {
        fn drop(&mut self) {
            panic!("synthetic destructor panic");
        }
    }
    let root = budget();
    let mut executor = Executor::new(1, root.clone()).unwrap();
    let handle = executor.spawn(0, DropPanic).unwrap();
    assert_eq!(executor.run_ready(1).failed, 1);
    assert_eq!(handle.status(), TaskStatus::Panicked);
    assert_eq!(root.usage().unwrap().get(Resource::Tasks), 0);
    drop(handle);
    drop(executor);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn dropping_pool_without_explicit_shutdown_cancels_or_completes_and_joins() {
    let root = budget();
    let handle = {
        let pool = BlockingPool::new(pool_config(1), root.clone()).unwrap();
        pool.submit(0, |_| Ok(())).unwrap()
    };
    assert!(matches!(
        handle.status(),
        TaskStatus::Completed | TaskStatus::Cancelled
    ));
    assert_eq!(root.usage().unwrap().get(Resource::Threads), 0);
    assert_eq!(root.usage().unwrap().get(Resource::Work), 0);
    drop(handle);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn async_send_waits_for_space_without_holding_permits_and_returns_on_close() {
    let root = budget();
    let (tx, mut rx) = channel::<String>(1, root.clone()).unwrap();
    let mut executor = Executor::new(2, root.clone()).unwrap();
    tx.try_send("first".to_owned(), 5).unwrap();
    let producer = tx.try_clone().unwrap();
    let outcome = Arc::new(Mutex::new(None::<Result<(), RuntimeError>>));
    let sink = outcome.clone();
    let task1 = executor
        .spawn(0, async move {
            let result = producer.send("second".to_owned(), 6).await;
            *sink.lock().unwrap() = Some(result.map_err(|error| error.kind));
            Ok(())
        })
        .unwrap();
    let before = root.usage().unwrap();
    // Queue is full, so the send parks pending and holds no permit.
    assert_eq!(executor.run_ready(4).pending, 1);
    assert_eq!(root.usage().unwrap(), before);
    // Freeing a slot wakes the parked sender, which delivers its payload.
    assert_eq!(*rx.try_recv().unwrap().unwrap().value(), "first");
    assert_eq!(executor.run_ready(4).completed, 1);
    assert_eq!(*outcome.lock().unwrap().as_ref().unwrap(), Ok(()));
    assert_eq!(*rx.try_recv().unwrap().unwrap().value(), "second");
    assert_eq!(task1.status(), TaskStatus::Completed);

    // Closing while parked returns the payload to the caller via `SendError`.
    let (tx2, mut rx2) = channel::<String>(1, root.clone()).unwrap();
    tx2.try_send("held".to_owned(), 4).unwrap();
    let producer = tx2.try_clone().unwrap();
    let returned = Arc::new(Mutex::new(None::<String>));
    let sink = returned.clone();
    let task2 = executor
        .spawn(0, async move {
            if let Err(error) = producer.send("rejected".to_owned(), 7).await {
                *sink.lock().unwrap() = Some(error.value);
            }
            Ok(())
        })
        .unwrap();
    assert_eq!(executor.run_ready(4).pending, 1);
    tx2.close().unwrap();
    assert_eq!(executor.run_ready(4).completed, 1);
    assert_eq!(returned.lock().unwrap().as_deref(), Some("rejected"));
    assert_eq!(task2.status(), TaskStatus::Completed);
    assert_eq!(*rx2.try_recv().unwrap().unwrap().value(), "held");

    drop(task1);
    drop(task2);
    drop(executor);
    drop(tx);
    drop(tx2);
    drop(rx);
    drop(rx2);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

#[test]
fn cpu_submitter_is_sendable_across_threads_and_closes_with_the_pool() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CpuSubmitter>();

    let root = budget();
    let mut pool = BlockingPool::new(pool_config(8), root.clone()).unwrap();
    let submitter = pool.submitter().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let observed = count.clone();
    let (submitter, handles) = std::thread::spawn(move || {
        let mut handles = Vec::new();
        for _ in 0..4 {
            let local = observed.clone();
            handles.push(
                submitter
                    .submit(0, move |_| {
                        local.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    })
                    .unwrap(),
            );
        }
        (submitter, handles)
    })
    .join()
    .unwrap();
    let from_main = submitter.submit(0, |_| Ok(())).unwrap();
    let report = pool.shutdown(Shutdown::Drain);
    assert_eq!(report.completed, 5);
    assert_eq!(count.load(Ordering::SeqCst), 4);
    assert!(matches!(
        submitter.submit(0, |_| Ok(())),
        Err(RuntimeError::Closed)
    ));
    drop(handles);
    drop(from_main);
    drop(submitter);
    drop(pool);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}
