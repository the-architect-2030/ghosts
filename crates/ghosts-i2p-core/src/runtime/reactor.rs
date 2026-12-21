//! Bounded edge-triggered I/O reactor backed by `mio`.
//!
//! The reactor is not an executor: [`Reactor::wait`] blocks in the OS selector,
//! records readiness for the affected sources and wakes the waker of whichever
//! task was waiting on each source. Polling those tasks is left to the
//! owner-driven executor through [`Driver`](super::Driver).
//!
//! Readiness is **edge-triggered** (mio uses `epoll`/`kqueue`), matching the
//! reference's Boost.Asio behavior: after a readiness wake a caller must read or
//! write until it observes [`std::io::ErrorKind::WouldBlock`] before awaiting the
//! same interest again, otherwise it may miss the next transition.
//!
//! Everything is hard-bounded: [`MAX_SOURCES`] registered sources and at most
//! [`MAX_EVENTS`] events per wait. [`ReactorHandle`] is cloneable, `Send + Sync`
//! and registers sources against the same OS selector, so a task or another
//! thread may add sources without borrowing the [`Reactor`] itself.

use mio::Poll as MioPoll;
use mio::event::Source;
use mio::{Events, Interest, Registry, Token, Waker};
use std::future::poll_fn;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll, Waker as TaskWaker};
use std::time::Duration;

/// Maximum number of sources registered with one reactor.
pub const MAX_SOURCES: usize = 4096;
/// Maximum number of events returned by a single wait.
pub const MAX_EVENTS: usize = 4096;
/// Token reserved for the reactor's internal wake handle (outside source range).
const WAKER_TOKEN: Token = Token(MAX_SOURCES);

struct Waiter {
    ready: bool,
    waker: Option<TaskWaker>,
}

struct Shared {
    registry: Registry,
    waiters: Mutex<Vec<Option<Waiter>>>,
}

/// Cloneable control handle for registering sources and arming readiness futures.
///
/// A handle keeps the selector alive and may outlive the owning [`Reactor`]; a
/// source deregisters itself on drop, so handles to dropped sources are simply
/// reclaimed on the next registration.
#[derive(Clone)]
pub struct ReactorHandle {
    shared: Arc<Shared>,
}

impl ReactorHandle {
    /// Register `source` for `interest` and return its token.
    ///
    /// Fails when all [`MAX_SOURCES`] slots are in use or the OS rejects the
    /// registration. The event token is bounded into the waiter table.
    pub fn register<S: Source>(&self, source: &mut S, interest: Interest) -> io::Result<usize> {
        let index = {
            let mut waiters = self.waiters()?;
            let index = waiters
                .iter()
                .position(Option::is_none)
                .ok_or_else(|| io::Error::other("reactor source limit reached"))?;
            waiters[index] = Some(Waiter {
                ready: false,
                waker: None,
            });
            index
        };
        if let Err(error) = self
            .shared
            .registry
            .register(source, Token(index), interest)
        {
            if let Ok(mut waiters) = self.waiters() {
                waiters[index] = None;
            }
            return Err(error);
        }
        Ok(index)
    }

    /// Change the interest set of an already registered source.
    pub fn reregister<S: Source>(
        &self,
        source: &mut S,
        token: usize,
        interest: Interest,
    ) -> io::Result<()> {
        self.shared
            .registry
            .reregister(source, Token(token), interest)
    }

    /// Remove a source and free its token.
    pub fn deregister<S: Source>(&self, source: &mut S, token: usize) -> io::Result<()> {
        self.shared.registry.deregister(source)?;
        if let Ok(mut waiters) = self.waiters()
            && let Some(slot) = waiters.get_mut(token)
        {
            *slot = None;
        }
        Ok(())
    }

    /// Arm `cx`'s waker for `token` unless readiness was already recorded.
    ///
    /// Returns `Ready(Ok(()))` once readiness was observed (and clears it), or
    /// `Ready(Err(_))` for an unknown token so callers fail instead of parking
    /// forever on a deregistered source.
    pub fn poll_ready(&self, token: usize, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut waiters = match self.waiters() {
            Ok(waiters) => waiters,
            Err(error) => return Poll::Ready(Err(error)),
        };
        let Some(slot) = waiters.get_mut(token).and_then(Option::as_mut) else {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::NotFound,
                "unknown reactor token",
            )));
        };
        if slot.ready {
            slot.ready = false;
            return Poll::Ready(Ok(()));
        }
        slot.waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn waiters(&self) -> io::Result<MutexGuard<'_, Vec<Option<Waiter>>>> {
        self.shared
            .waiters
            .lock()
            .map_err(|_| io::Error::other("reactor waiter lock poisoned"))
    }
}

/// Owner of the OS selector. Only the owner blocks in [`wait`](Reactor::wait);
/// registration may be shared through [`handle`](Reactor::handle).
pub struct Reactor {
    poll: MioPoll,
    events: Events,
    shared: Arc<Shared>,
    waker: Arc<Waker>,
    wake_buffer: Vec<TaskWaker>,
}

impl Reactor {
    /// Create a reactor with a per-wait event batch of `max_events` (1..=4096).
    pub fn new(max_events: usize) -> io::Result<Self> {
        if max_events == 0 || max_events > MAX_EVENTS {
            return Err(io::Error::other("reactor event capacity out of range"));
        }
        let poll = MioPoll::new()?;
        let registry = poll.registry().try_clone()?;
        let waker = Arc::new(Waker::new(poll.registry(), WAKER_TOKEN)?);
        let mut waiters = Vec::new();
        waiters
            .try_reserve_exact(MAX_SOURCES)
            .map_err(|_| io::Error::other("reactor source table allocation failed"))?;
        waiters.resize_with(MAX_SOURCES, || None);
        Ok(Self {
            poll,
            events: Events::with_capacity(max_events),
            shared: Arc::new(Shared {
                registry,
                waiters: Mutex::new(waiters),
            }),
            waker,
            wake_buffer: Vec::new(),
        })
    }

    /// A cloneable handle for registering sources from anywhere.
    pub fn handle(&self) -> ReactorHandle {
        ReactorHandle {
            shared: self.shared.clone(),
        }
    }

    /// A wake handle that interrupts a blocked [`wait`](Reactor::wait) from
    /// another thread (the handle is shared as an `Arc` because mio allows only
    /// one waker per selector).
    pub fn waker(&self) -> Arc<Waker> {
        self.waker.clone()
    }

    /// Block up to `timeout` for readiness and wake the affected tasks.
    ///
    /// Returns the number of source events observed. The internal wake handle
    /// (used by [`waker`](Reactor::waker)) is not counted as a source event.
    pub fn wait(&mut self, timeout: Option<Duration>) -> io::Result<usize> {
        self.poll.poll(&mut self.events, timeout)?;
        let mut buffer = std::mem::take(&mut self.wake_buffer);
        buffer.clear();
        let mut woken = 0usize;
        {
            let mut waiters = self
                .shared
                .waiters
                .lock()
                .map_err(|_| io::Error::other("reactor waiter lock poisoned"))?;
            for event in self.events.iter() {
                let token = event.token().0;
                if token >= MAX_SOURCES {
                    continue;
                }
                if let Some(slot) = waiters.get_mut(token).and_then(Option::as_mut) {
                    slot.ready = true;
                    if let Some(waker) = slot.waker.take() {
                        buffer.push(waker);
                    }
                    woken += 1;
                }
            }
        }
        // Wake after releasing the lock; a waker may reenter the reactor.
        for waker in buffer.drain(..) {
            waker.wake();
        }
        self.wake_buffer = buffer;
        Ok(woken)
    }
}

/// A mio stream paired with its reactor registration.
///
/// The stream owns its registration and deregisters on drop. `S` is any mio
/// source that is also a blocking-style `Read + Write` (mio sockets are
/// non-blocking, so `Read`/`Write` return `WouldBlock` when drained).
pub struct AsyncStream<S: Source> {
    io: S,
    token: usize,
    handle: ReactorHandle,
    interest: Interest,
}

impl<S: Source + Read + Write> AsyncStream<S> {
    /// Register `io` for read readiness and take ownership of it.
    pub fn new(handle: ReactorHandle, mut io: S) -> io::Result<Self> {
        let token = handle.register(&mut io, Interest::READABLE)?;
        Ok(Self {
            io,
            token,
            handle,
            interest: Interest::READABLE,
        })
    }

    /// The reactor token owned by this stream.
    pub fn token(&self) -> usize {
        self.token
    }

    /// Borrow the wrapped mio source (for `local_addr`, `peer_addr`, etc.).
    pub fn get_ref(&self) -> &S {
        &self.io
    }

    /// Await read readiness. Reads should be retried until `WouldBlock`.
    pub async fn readable(&mut self) -> io::Result<()> {
        self.set_interest(Interest::READABLE)?;
        poll_fn(|cx| self.handle.poll_ready(self.token, cx)).await
    }

    /// Await write readiness. Writes should be retried until `WouldBlock`.
    pub async fn writable(&mut self) -> io::Result<()> {
        self.set_interest(Interest::WRITABLE)?;
        poll_fn(|cx| self.handle.poll_ready(self.token, cx)).await
    }

    /// Non-blocking read; returns `WouldBlock` when no data is ready.
    pub fn try_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.io.read(buf)
    }

    /// Non-blocking write; returns `WouldBlock` when the buffer is full.
    pub fn try_write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.io.write(buf)
    }

    fn set_interest(&mut self, interest: Interest) -> io::Result<()> {
        if self.interest != interest {
            self.handle.reregister(&mut self.io, self.token, interest)?;
            self.interest = interest;
        }
        Ok(())
    }
}

impl<S: Source> Drop for AsyncStream<S> {
    fn drop(&mut self) {
        let _ = self.handle.deregister(&mut self.io, self.token);
    }
}

/// A mio listener paired with its reactor registration.
pub struct AsyncListener<S: ListenerSource> {
    io: S,
    token: usize,
    handle: ReactorHandle,
}

/// Adapter that a mio listener exposes for [`AsyncListener`].
pub trait ListenerSource: Source {
    /// Accepted connection type.
    type Stream: Source + Read + Write;
    /// Address reported by the OS on accept.
    type Address;

    /// Non-blocking accept; returns `WouldBlock` when no connection is pending.
    fn try_accept(&self) -> io::Result<(Self::Stream, Self::Address)>;
}

impl ListenerSource for mio::net::TcpListener {
    type Stream = mio::net::TcpStream;
    type Address = std::net::SocketAddr;

    fn try_accept(&self) -> io::Result<(Self::Stream, Self::Address)> {
        self.accept()
    }
}

#[cfg(unix)]
impl ListenerSource for mio::net::UnixListener {
    type Stream = mio::net::UnixStream;
    type Address = std::os::unix::net::SocketAddr;

    fn try_accept(&self) -> io::Result<(Self::Stream, Self::Address)> {
        self.accept()
    }
}

impl<S: ListenerSource> AsyncListener<S> {
    /// Register `io` for read readiness and take ownership of it.
    pub fn new(handle: ReactorHandle, mut io: S) -> io::Result<Self> {
        let token = handle.register(&mut io, Interest::READABLE)?;
        Ok(Self { io, token, handle })
    }

    /// The reactor token owned by this listener.
    pub fn token(&self) -> usize {
        self.token
    }

    /// Borrow the wrapped mio listener.
    pub fn get_ref(&self) -> &S {
        &self.io
    }

    /// Await and accept one connection, returning a registered [`AsyncStream`].
    ///
    /// The backlog is drained first: edge-triggered readiness is only reported on
    /// a transition, so a second already-queued connection must be taken without
    /// waiting for a fresh edge.
    pub async fn accept(&mut self) -> io::Result<AsyncStream<S::Stream>> {
        loop {
            match self.io.try_accept() {
                Ok((stream, _address)) => {
                    return AsyncStream::new(self.handle.clone(), stream);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
            poll_fn(|cx| self.handle.poll_ready(self.token, cx)).await?;
        }
    }
}

impl<S: ListenerSource> Drop for AsyncListener<S> {
    fn drop(&mut self) {
        let _ = self.handle.deregister(&mut self.io, self.token);
    }
}
