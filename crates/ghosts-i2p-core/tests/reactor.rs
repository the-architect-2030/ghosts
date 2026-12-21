//! I/O reactor and event-loop driver tests.
//!
//! These use only in-process/loopback OS primitives: connected `AF_UNIX`
//! socketpairs and a filesystem `AF_UNIX` listener under the temp directory. No
//! external network, DNS or peer is contacted, and every socket is non-blocking
//! and short-lived.

use ghosts_i2p_core::limits::*;
use ghosts_i2p_core::runtime::*;
use std::future::Future;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

fn budget() -> Budget {
    Budget::root(Quota::new(64 * 1024 * 1024, 128, 128, 128, 32, 8), 64).unwrap()
}

fn driver(task_capacity: usize) -> Driver {
    let executor = Executor::new(task_capacity, budget()).unwrap();
    let reactor = Reactor::new(64).unwrap();
    Driver::new(executor, reactor)
}

#[test]
fn reactor_rejects_out_of_range_event_capacities() {
    assert!(Reactor::new(0).is_err());
    assert!(Reactor::new(MAX_EVENTS + 1).is_err());
    assert!(Reactor::new(MAX_EVENTS).is_ok());
    assert!(Reactor::new(1).is_ok());
}

#[test]
fn reactor_observes_readiness_and_unknown_tokens_fail() {
    let mut reactor = Reactor::new(64).unwrap();
    let handle = reactor.handle();

    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    assert!(matches!(handle.poll_ready(3, &mut cx), Poll::Ready(Err(_))));
    assert!(matches!(
        handle.poll_ready(MAX_SOURCES + 9, &mut cx),
        Poll::Ready(Err(_))
    ));

    let (mut a, mut b) = mio::net::UnixStream::pair().unwrap();
    let token = handle.register(&mut a, mio::Interest::READABLE).unwrap();
    assert_eq!(token, 0);
    // Nothing pending yet: a short wait times out without a source event.
    assert_eq!(reactor.wait(Some(Duration::from_millis(2))).unwrap(), 0);
    assert!(matches!(handle.poll_ready(token, &mut cx), Poll::Pending));

    b.write_all(b"x").unwrap();
    assert!(reactor.wait(Some(Duration::from_secs(2))).unwrap() >= 1);
    assert!(matches!(
        handle.poll_ready(token, &mut cx),
        Poll::Ready(Ok(()))
    ));
    // Readiness is cleared once observed, so a second poll parks again.
    assert!(matches!(handle.poll_ready(token, &mut cx), Poll::Pending));

    handle.deregister(&mut a, token).unwrap();
    assert!(matches!(
        handle.poll_ready(token, &mut cx),
        Poll::Ready(Err(_))
    ));
}

#[test]
fn stream_and_listener_drop_free_their_tokens() {
    let reactor = Reactor::new(4).unwrap();
    let handle = reactor.handle();

    let (a, _a_peer) = mio::net::UnixStream::pair().unwrap();
    let stream = AsyncStream::new(handle.clone(), a).unwrap();
    assert_eq!(stream.token(), 0);
    drop(stream);

    let (c, _c_peer) = mio::net::UnixStream::pair().unwrap();
    let stream = AsyncStream::new(handle.clone(), c).unwrap();
    assert_eq!(stream.token(), 0);
    drop(stream);

    let dir = std::env::temp_dir();
    let path = dir.join(format!(
        "ghosts-i2p-reactor-drop-{}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let listener = mio::net::UnixListener::bind(&path).unwrap();
    let listener = AsyncListener::new(handle, listener).unwrap();
    assert_eq!(listener.token(), 0);
    drop(listener);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn reactor_waker_interrupts_a_blocked_wait_from_another_thread() {
    let mut reactor = Reactor::new(4).unwrap();
    let waker = reactor.waker();
    let thread = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(10));
        waker.wake().unwrap();
    });
    // Bounded generously; the wake should arrive long before the timeout.
    assert_eq!(reactor.wait(Some(Duration::from_secs(5))).unwrap(), 0);
    thread.join().unwrap();
}

#[test]
fn driver_reads_a_message_over_a_unix_socketpair() {
    let mut driver = driver(4);
    let handle = driver.handle();
    let (a, mut peer) = mio::net::UnixStream::pair().unwrap();
    let stream = AsyncStream::new(handle, a).unwrap();

    let received = std::sync::Arc::new(AtomicUsize::new(0));
    let observed = std::sync::Arc::clone(&received);
    let task = driver
        .executor_mut()
        .spawn(0, async move {
            let mut stream = stream;
            let mut buf = [0u8; 4];
            let mut filled = 0;
            while filled < buf.len() {
                stream.readable().await.map_err(|_| TaskFailure::Io)?;
                match stream.try_read(&mut buf[filled..]) {
                    Ok(0) => return Err(TaskFailure::Io),
                    Ok(n) => filled += n,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => return Err(TaskFailure::Io),
                }
            }
            assert_eq!(&buf, b"ping");
            observed.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .unwrap();

    peer.write_all(b"ping").unwrap();
    let report = driver
        .run_until_idle(Duration::from_millis(50), 20, 64)
        .unwrap();
    assert_eq!(report.completed, 1);
    assert_eq!(report.failed, 0);
    assert_eq!(received.load(Ordering::SeqCst), 1);
    assert_eq!(task.status(), TaskStatus::Completed);
}

#[test]
fn driver_writes_only_after_write_readiness() {
    let mut driver = driver(4);
    let handle = driver.handle();
    let (a, mut peer) = mio::net::UnixStream::pair().unwrap();
    let stream = AsyncStream::new(handle, a).unwrap();

    let task = driver
        .executor_mut()
        .spawn(0, async move {
            let mut stream = stream;
            stream.writable().await.map_err(|_| TaskFailure::Io)?;
            let mut sent = 0;
            while sent < 4 {
                match stream.try_write(&b"pong"[sent..]) {
                    Ok(0) => return Err(TaskFailure::Io),
                    Ok(n) => sent += n,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        stream.writable().await.map_err(|_| TaskFailure::Io)?;
                    }
                    Err(_) => return Err(TaskFailure::Io),
                }
            }
            Ok(())
        })
        .unwrap();

    let report = driver
        .run_until_idle(Duration::from_millis(50), 20, 64)
        .unwrap();
    assert_eq!(report.completed, 1);
    assert_eq!(task.status(), TaskStatus::Completed);

    let mut buf = [0u8; 4];
    peer.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"pong");
}

#[test]
fn listener_accepts_and_serves_a_connection() {
    let mut driver = driver(4);
    let handle = driver.handle();

    let dir = std::env::temp_dir();
    let path = dir.join(format!(
        "ghosts-i2p-reactor-accept-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    let _ = std::fs::remove_file(&path);
    let listener = mio::net::UnixListener::bind(&path).unwrap();
    let listener = AsyncListener::new(handle, listener).unwrap();

    let task = driver
        .executor_mut()
        .spawn(0, async move {
            let mut listener = listener;
            let mut connection = listener.accept().await.map_err(|_| TaskFailure::Io)?;
            let mut buf = [0u8; 2];
            let mut filled = 0;
            while filled < buf.len() {
                connection.readable().await.map_err(|_| TaskFailure::Io)?;
                match connection.try_read(&mut buf[filled..]) {
                    Ok(0) => return Err(TaskFailure::Io),
                    Ok(n) => filled += n,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => return Err(TaskFailure::Io),
                }
            }
            assert_eq!(&buf, b"hi");
            Ok(())
        })
        .unwrap();

    let mut client = std::os::unix::net::UnixStream::connect(&path).unwrap();
    client.write_all(b"hi").unwrap();
    let report = driver
        .run_until_idle(Duration::from_millis(50), 20, 64)
        .unwrap();
    assert_eq!(report.completed, 1);
    assert_eq!(task.status(), TaskStatus::Completed);

    drop(client);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn listener_drains_a_queued_backlog_without_a_new_edge() {
    let mut driver = driver(4);
    let handle = driver.handle();

    let dir = std::env::temp_dir();
    let path = dir.join(format!(
        "ghosts-i2p-reactor-backlog-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    let _ = std::fs::remove_file(&path);
    let listener = mio::net::UnixListener::bind(&path).unwrap();
    let listener = AsyncListener::new(handle, listener).unwrap();

    let task = driver
        .executor_mut()
        .spawn(0, async move {
            let mut listener = listener;
            let mut accepted = 0;
            while accepted < 2 {
                let _connection = listener.accept().await.map_err(|_| TaskFailure::Io)?;
                accepted += 1;
            }
            Ok(())
        })
        .unwrap();

    // Queue both connections before driving: a single readiness edge is produced,
    // so the second accept must come from draining the backlog, not a new edge.
    let first = std::os::unix::net::UnixStream::connect(&path).unwrap();
    let second = std::os::unix::net::UnixStream::connect(&path).unwrap();
    let report = driver
        .run_until_idle(Duration::from_millis(50), 20, 64)
        .unwrap();
    assert_eq!(report.completed, 1);
    assert_eq!(task.status(), TaskStatus::Completed);

    drop((first, second));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn run_until_idle_returns_immediately_without_tasks() {
    let mut driver = driver(2);
    let report = driver
        .run_until_idle(Duration::from_millis(1), 4, 8)
        .unwrap();
    assert_eq!(report, DriverReport::default());
}

#[test]
fn driver_abort_cancels_pending_tasks_and_refunds_budgets() {
    let root = budget();
    let executor = Executor::new(4, root.clone()).unwrap();
    let reactor = Reactor::new(8).unwrap();
    let mut driver = Driver::new(executor, reactor);

    let task = driver
        .executor_mut()
        .spawn(0, std::future::pending())
        .unwrap();
    assert_eq!(root.usage().unwrap().get(Resource::Tasks), 1);
    driver.abort_all();
    assert_eq!(task.status(), TaskStatus::Cancelled);
    assert_eq!(root.usage().unwrap().get(Resource::Tasks), 0);
    // The executor's own fixed table stays charged until the driver is dropped.
    drop(driver);
    drop(task);
    assert_eq!(root.usage().unwrap(), Quota::ZERO);
}

// Keep `Future` in scope for the async blocks above without an unstable feature.
#[allow(dead_code)]
fn assert_future_is_send<F: Future + Send>(_: F) {}
