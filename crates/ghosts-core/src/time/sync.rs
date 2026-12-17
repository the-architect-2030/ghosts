//! Explicit nonblocking SNTP supervision. Constructors send nothing. No DNS,
//! server discovery, OS clock mutation or worker threads.
use super::{
    AdjustmentPolicy, Clock, Deadline, Monotonic, SyncSchedule, TimeAdjuster, TimeError, Timestamp,
    ntp::Request,
};
use crate::runtime::{ReactorHandle, RuntimeError, TimerHandle};
use mio::{Interest, net::UdpSocket as MioUdpSocket};
use std::{
    future::{Future, poll_fn},
    io,
    net::{SocketAddr, UdpSocket},
    pin::pin,
    task::{Context, Poll},
    time::Duration,
};

/// An operator-supplied source group is one vote even across several addresses.
#[derive(Clone, Copy)]
pub struct Server {
    pub endpoint: SocketAddr,
    pub source: u64,
}

pub trait Datagram {
    fn send(&mut self, to: SocketAddr, body: &[u8; 48]) -> io::Result<usize>;
    /// Use one extra byte so oversized packets cannot be truncated to 48.
    fn receive(&mut self, body: &mut [u8; 49]) -> io::Result<(usize, SocketAddr)>;
}

/// Explicitly provided socket, never constructed by the router automatically.
pub struct NonblockingUdp(UdpSocket);
impl NonblockingUdp {
    pub fn new(socket: UdpSocket) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        Ok(Self(socket))
    }
}
impl Datagram for NonblockingUdp {
    fn send(&mut self, to: SocketAddr, body: &[u8; 48]) -> io::Result<usize> {
        self.0.send_to(body, to)
    }
    fn receive(&mut self, body: &mut [u8; 49]) -> io::Result<(usize, SocketAddr)> {
        self.0.recv_from(body)
    }
}

/// Read readiness for an edge-triggered reactor source. After `Ready`, callers
/// must drain with [`Datagram::receive`] until it fails with `WouldBlock`.
pub trait AsyncDatagram: Datagram {
    fn poll_readable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

/// A nonblocking UDP socket registered with an M07 [`ReactorHandle`]. The
/// socket is supplied by the caller; construction never binds or connects.
pub struct ReactorUdp {
    socket: MioUdpSocket,
    handle: ReactorHandle,
    token: usize,
}
impl ReactorUdp {
    pub fn new(socket: UdpSocket, handle: ReactorHandle) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let mut socket = MioUdpSocket::from_std(socket);
        let token = handle.register(&mut socket, Interest::READABLE)?;
        Ok(Self {
            socket,
            handle,
            token,
        })
    }
    pub fn token(&self) -> usize {
        self.token
    }
}
impl Datagram for ReactorUdp {
    fn send(&mut self, to: SocketAddr, body: &[u8; 48]) -> io::Result<usize> {
        self.socket.send_to(body, to)
    }
    fn receive(&mut self, body: &mut [u8; 49]) -> io::Result<(usize, SocketAddr)> {
        self.socket.recv_from(body)
    }
}
impl AsyncDatagram for ReactorUdp {
    fn poll_readable(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.handle.poll_ready(self.token, cx)
    }
}
impl Drop for ReactorUdp {
    fn drop(&mut self) {
        let _ = self.handle.deregister(&mut self.socket, self.token);
    }
}

struct InFlight {
    request: Request,
    sent: Monotonic,
    end: Deadline,
}
struct Slot {
    server: Server,
    schedule: SyncSchedule,
    last: Option<Timestamp>,
    pending: Option<InFlight>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Idle,
    Sent,
    TimedOut,
    Ignored,
    Sample,
    Consensus,
    Stopped,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Time(TimeError),
    Io(io::ErrorKind),
    Runtime(RuntimeError),
}
impl From<TimeError> for Error {
    fn from(e: TimeError) -> Self {
        Self::Time(e)
    }
}
impl From<RuntimeError> for Error {
    fn from(e: RuntimeError) -> Self {
        Self::Runtime(e)
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "time supervision: {self:?}")
    }
}
impl std::error::Error for Error {}

pub struct Supervisor {
    slots: Vec<Slot>,
    adjuster: TimeAdjuster,
    max_rtt: Duration,
    clock: Monotonic,
    cursor: usize,
    stopped: bool,
}
impl Supervisor {
    pub fn new(
        policy: AdjustmentPolicy,
        servers: &[Server],
        interval: Duration,
        retry: Duration,
    ) -> Result<Self, TimeError> {
        let adjuster = TimeAdjuster::new(policy)?;
        if servers.len() > policy.capacity || servers.len() < policy.quorum {
            return Err(TimeError::Policy);
        }
        let mut slots = Vec::with_capacity(servers.len());
        let mut sources = std::collections::BTreeSet::new();
        for (i, &server) in servers.iter().enumerate() {
            let ip = server.endpoint.ip().to_canonical();
            if ip.is_unspecified()
                || ip.is_multicast()
                || server.endpoint.port() == 0
                || servers[..i]
                    .iter()
                    .any(|s| s.endpoint.ip().to_canonical() == ip)
            {
                return Err(TimeError::Policy);
            }
            sources.insert(server.source);
            slots.push(Slot {
                server,
                schedule: SyncSchedule::new(interval, retry)?,
                last: None,
                pending: None,
            });
        }
        if sources.len() < policy.quorum {
            return Err(TimeError::Policy);
        }
        Ok(Self {
            slots,
            adjuster,
            max_rtt: policy.max_rtt,
            clock: Monotonic::from_micros(0),
            cursor: 0,
            stopped: false,
        })
    }
    fn advance(&mut self, now: Monotonic) -> Result<(), TimeError> {
        if now < self.clock {
            return Err(TimeError::ClockRegression);
        }
        self.clock = now;
        Ok(())
    }
    /// One fair timer turn: one endpoint, at most one datagram. The runtime
    /// controls turn frequency; WouldBlock yields without looping.
    pub fn tick(&mut self, clock: &impl Clock, io: &mut impl Datagram) -> Result<Progress, Error> {
        if self.stopped {
            return Ok(Progress::Stopped);
        }
        let now = clock.monotonic()?;
        self.advance(now)?;
        let index = self.cursor;
        self.cursor = (index + 1) % self.slots.len();
        let slot = &mut self.slots[index];
        if let Some(pending) = &slot.pending {
            if !pending.end.expired(now) {
                return Ok(Progress::Idle);
            }
            slot.pending = None;
            slot.schedule.completed(now, false)?;
            return Ok(Progress::TimedOut);
        }
        if !slot.schedule.due(now) {
            return Ok(Progress::Idle);
        }
        let wall = clock.wall()?;
        // A rolled-back wall clock must never reuse a prior origin stamp.
        if slot.last.is_some_and(|last| wall <= last) {
            return Err(TimeError::ClockRegression.into());
        }
        let end = Deadline::after(now, self.max_rtt)?;
        let request = Request::new(wall);
        match io.send(slot.server.endpoint, request.bytes()) {
            Ok(48) => {
                slot.last = Some(wall);
                slot.pending = Some(InFlight {
                    request,
                    sent: now,
                    end,
                });
                Ok(Progress::Sent)
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Progress::Idle),
            result => {
                slot.schedule.completed(now, false)?;
                Err(Error::Io(
                    result.err().map_or(io::ErrorKind::WriteZero, |e| e.kind()),
                ))
            }
        }
    }
    /// One receive attempt. Bad origins and wrong endpoints cannot consume
    /// another source's slot. Successful observations are single use.
    pub fn receive(
        &mut self,
        clock: &impl Clock,
        io: &mut impl Datagram,
    ) -> Result<Progress, Error> {
        if self.stopped {
            return Ok(Progress::Stopped);
        }
        let now = clock.monotonic()?;
        self.advance(now)?;
        let mut buf = [0; 49];
        let (length, from) = match io.receive(&mut buf) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(Progress::Idle),
            Err(e) => return Err(Error::Io(e.kind())),
        };
        if length != 48 {
            return Ok(Progress::Ignored);
        }
        let Some(slot) = self.slots.iter_mut().find(|s| s.server.endpoint == from) else {
            return Ok(Progress::Ignored);
        };
        let Some(pending) = &slot.pending else {
            return Ok(Progress::Ignored);
        };
        if pending.end.expired(now) {
            slot.pending = None;
            slot.schedule.completed(now, false)?;
            return Ok(Progress::TimedOut);
        }
        let elapsed = now.elapsed_since(pending.sent)?;
        let sample = match pending
            .request
            .observe(&buf[..48], clock.wall()?, elapsed, self.max_rtt)
        {
            Ok(value) => value,
            Err(TimeError::Sample) => return Ok(Progress::Ignored),
            Err(e) => return Err(e.into()),
        };
        slot.pending = None;
        let vote =
            self.adjuster
                .submit(slot.server.source, sample.offset_ms, sample.round_trip, now);
        slot.schedule.completed(now, vote.is_ok())?;
        match vote {
            Ok(true) => Ok(Progress::Consensus),
            Ok(false) => Ok(Progress::Sample),
            Err(TimeError::Sample) => Ok(Progress::Ignored),
            Err(e) => Err(e.into()),
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Time until the next timeout or scheduled attempt across all sources.
    /// `Some(0)` means work is due now; `None` means the supervisor is stopped.
    pub fn wait(&self, now: Monotonic) -> Option<Duration> {
        if self.stopped {
            return None;
        }
        self.slots
            .iter()
            .filter_map(|slot| match &slot.pending {
                Some(pending) => Some(pending.end.remaining(now)),
                None => slot.schedule.wait(now),
            })
            .min()
    }

    pub fn adjusted(&mut self, clock: &impl Clock) -> Result<Timestamp, TimeError> {
        let now = clock.monotonic()?;
        self.advance(now)?;
        let wall = clock.wall()?;
        if self.stopped {
            return Ok(wall);
        }
        self.adjuster.adjusted(wall, now)
    }

    pub fn stop(&mut self) {
        self.stopped = true;
        for s in &mut self.slots {
            s.schedule.stop();
            s.pending = None;
        }
    }
}

/// Maximum datagrams consumed in one [`Pump::turn`] before yielding to the
/// executor. If more may be queued, the next turn continues without waiting for
/// a fresh edge-triggered readiness event.
pub const MAX_RECEIVES_PER_TURN: usize = 16;

enum Wake {
    Readable,
    Timeout,
}

fn rank(progress: Progress) -> u8 {
    match progress {
        Progress::Idle => 0,
        Progress::Ignored => 1,
        Progress::TimedOut => 2,
        Progress::Sample => 3,
        Progress::Consensus => 4,
        Progress::Sent => 5,
        Progress::Stopped => 6,
    }
}

/// Runtime adapter that drives a [`Supervisor`] inside the cooperative M07
/// runtime: a [`TimerHandle`] supplies deadline wakeups and an
/// [`AsyncDatagram`] supplies socket readability. Each [`turn`](Self::turn)
/// performs bounded work. Callers own the loop and should not spin when a
/// send repeatedly reports `Idle` due to write backpressure.
pub struct Pump<C, D> {
    supervisor: Supervisor,
    clock: C,
    io: D,
    timers: TimerHandle,
    drain: bool,
}
impl<C: Clock, D: AsyncDatagram> Pump<C, D> {
    pub fn new(supervisor: Supervisor, clock: C, io: D, timers: TimerHandle) -> Self {
        Self {
            supervisor,
            clock,
            io,
            timers,
            drain: false,
        }
    }
    pub fn supervisor(&self) -> &Supervisor {
        &self.supervisor
    }
    pub fn supervisor_mut(&mut self) -> &mut Supervisor {
        &mut self.supervisor
    }
    pub fn adjusted(&mut self) -> Result<Timestamp, TimeError> {
        self.supervisor.adjusted(&self.clock)
    }
    /// Wait for socket readability or the next deadline, then perform at most
    /// one send attempt or one bounded batch of receives. Dropping the future
    /// cancels the wait; no background task or socket is owned elsewhere.
    pub async fn turn(&mut self) -> Result<Progress, Error> {
        if self.drain {
            return self.receive_batch();
        }
        let now = self.clock.monotonic()?;
        let Some(wait) = self.supervisor.wait(now) else {
            return Ok(Progress::Stopped);
        };
        if wait.is_zero() {
            return self.supervisor.tick(&self.clock, &mut self.io);
        }
        let mut sleep = pin!(self.timers.sleep(wait)?);
        let wake = poll_fn(|cx| {
            match self.io.poll_readable(cx) {
                Poll::Ready(Ok(())) => return Poll::Ready(Ok(Wake::Readable)),
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(Error::Io(error.kind())));
                }
                Poll::Pending => {}
            }
            match sleep.as_mut().poll(cx) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(Wake::Timeout)),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        match wake {
            Wake::Readable => self.receive_batch(),
            Wake::Timeout => self.supervisor.tick(&self.clock, &mut self.io),
        }
    }
    fn receive_batch(&mut self) -> Result<Progress, Error> {
        self.drain = false;
        let mut best = Progress::Idle;
        for _ in 0..MAX_RECEIVES_PER_TURN {
            let progress = self.supervisor.receive(&self.clock, &mut self.io)?;
            if progress == Progress::Idle {
                return Ok(best);
            }
            if progress == Progress::Stopped {
                return Ok(progress);
            }
            if rank(progress) > rank(best) {
                best = progress;
            }
        }
        self.drain = true;
        Ok(best)
    }
}
