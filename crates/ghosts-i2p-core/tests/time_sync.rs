use ghosts_i2p_core::{
    limits::{Budget, Quota},
    runtime::{Reactor, RuntimeError, TimerHandle, TimerSet},
    time::{AdjustmentPolicy, Clock, Monotonic, TimeError, Timestamp, VirtualClock, sync::*},
};
use std::{
    collections::VecDeque,
    future::Future,
    io,
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    task::{Context, Poll, Waker},
    time::Duration,
};
const SECOND: Duration = Duration::from_secs(1);
#[derive(Default)]
struct Fake {
    sent: Vec<(SocketAddr, [u8; 48])>,
    received: VecDeque<(SocketAddr, Vec<u8>)>,
    blocked: bool,
}
impl Datagram for Fake {
    fn send(&mut self, to: SocketAddr, body: &[u8; 48]) -> io::Result<usize> {
        if self.blocked {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.sent.push((to, *body));
        Ok(48)
    }
    fn receive(&mut self, out: &mut [u8; 49]) -> io::Result<(usize, SocketAddr)> {
        let Some((from, bytes)) = self.received.pop_front() else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        let n = bytes.len().min(49);
        out[..n].copy_from_slice(&bytes[..n]);
        Ok((n, from))
    }
}
fn servers() -> [Server; 3] {
    std::array::from_fn(|i| Server {
        endpoint: SocketAddr::from(([192, 0, 2, i as u8 + 1], 123)),
        source: i as u64,
    })
}
fn setup(servers: &[Server]) -> Result<Supervisor, TimeError> {
    Supervisor::new(
        AdjustmentPolicy {
            max_offset_ms: 2000,
            max_rtt: 3 * SECOND,
            freshness: 10 * SECOND,
            quorum: 3,
            capacity: 4,
            max_spread_ms: 5,
        },
        servers,
        30 * SECOND,
        SECOND,
    )
}
fn response(bytes: &[u8; 48]) -> Vec<u8> {
    let mut packet = vec![0; 48];
    packet[0] = 0x24;
    packet[1] = 1;
    packet[24..32].copy_from_slice(&bytes[40..48]);
    // A server reporting Unix second 1001, exactly one second ahead of client.
    packet[32..36].copy_from_slice(&[0x83, 0xaa, 0x82, 0x69]);
    packet[40..44].copy_from_slice(&[0x83, 0xaa, 0x82, 0x69]);
    packet
}
fn clock() -> VirtualClock {
    VirtualClock::new(Timestamp::from_millis(1_000_000), Monotonic::from_micros(0))
}
#[test]
fn wrong_endpoint_origin_oversize_and_replay_do_not_supply_votes() {
    let mut s = setup(&servers()).unwrap();
    let mut clock = clock();
    let mut io = Fake::default();
    for _ in 0..3 {
        assert_eq!(s.tick(&clock, &mut io), Ok(Progress::Sent));
    }
    let (from, b) = io.sent[0];
    let good = response(&b);
    let mut wrong = good.clone();
    wrong[24] ^= 1;
    let mut long = good.clone();
    long.extend_from_slice(&[0; 100]);
    for (addr, body) in [
        (SocketAddr::new(from.ip(), 124), good.clone()),
        (from, wrong),
        (from, long),
    ] {
        io.received.push_back((addr, body));
        assert_eq!(s.receive(&clock, &mut io), Ok(Progress::Ignored));
    }
    for i in 0..3 {
        let (endpoint, request) = io.sent[i];
        io.received.push_back((endpoint, response(&request)));
        assert_eq!(
            s.receive(&clock, &mut io),
            Ok(if i == 2 {
                Progress::Consensus
            } else {
                Progress::Sample
            })
        );
        io.received.push_back((endpoint, response(&request)));
        assert_eq!(s.receive(&clock, &mut io), Ok(Progress::Ignored));
    }
    assert_eq!(s.adjusted(&clock).unwrap().millis(), 1_001_000);
    clock.advance(10 * SECOND).unwrap();
    assert_eq!(s.adjusted(&clock).unwrap(), clock.wall().unwrap());
}
#[test]
fn deadlines_retry_backpressure_and_cancellation() {
    let mut s = setup(&servers()).unwrap();
    let mut clock = clock();
    let mut io = Fake {
        blocked: true,
        ..Fake::default()
    };
    assert_eq!(s.tick(&clock, &mut io), Ok(Progress::Idle));
    io.blocked = false;
    for _ in 0..3 {
        s.tick(&clock, &mut io).unwrap();
    }
    clock.advance(3 * SECOND).unwrap();
    let (endpoint, b) = io.sent[0];
    io.received.push_back((endpoint, response(&b)));
    assert_eq!(s.receive(&clock, &mut io), Ok(Progress::TimedOut));
    assert_eq!(s.tick(&clock, &mut io), Ok(Progress::Idle));
    for _ in 0..2 {
        assert_eq!(s.tick(&clock, &mut io), Ok(Progress::TimedOut));
    }
    clock.advance(SECOND).unwrap();
    clock.set_wall(Timestamp::from_millis(1_000_000));
    assert_eq!(
        s.tick(&clock, &mut io),
        Err(Error::Time(TimeError::ClockRegression))
    );
    s.stop();
    assert_eq!(s.tick(&clock, &mut io), Ok(Progress::Stopped));
    assert_eq!(s.receive(&clock, &mut io), Ok(Progress::Stopped));
    assert_eq!(io.sent.len(), 3);
}
#[test]
fn aliases_and_insufficient_independent_sources_are_rejected() {
    let mut list = servers();
    list[1].endpoint = "[::ffff:192.0.2.1]:124".parse().unwrap();
    assert_eq!(setup(&list).err(), Some(TimeError::Policy));
    let mut list = servers();
    list[2].source = list[0].source;
    assert_eq!(setup(&list).err(), Some(TimeError::Policy));
}

#[derive(Default)]
struct AsyncState {
    sent: Vec<(SocketAddr, [u8; 48])>,
    received: VecDeque<(SocketAddr, Vec<u8>)>,
    polled: usize,
}
#[derive(Clone, Default)]
struct AsyncIo(std::rc::Rc<std::cell::RefCell<AsyncState>>);
impl Datagram for AsyncIo {
    fn send(&mut self, to: SocketAddr, body: &[u8; 48]) -> io::Result<usize> {
        self.0.borrow_mut().sent.push((to, *body));
        Ok(48)
    }
    fn receive(&mut self, out: &mut [u8; 49]) -> io::Result<(usize, SocketAddr)> {
        let mut state = self.0.borrow_mut();
        let Some((from, bytes)) = state.received.pop_front() else {
            return Err(io::ErrorKind::WouldBlock.into());
        };
        let n = bytes.len().min(49);
        out[..n].copy_from_slice(&bytes[..n]);
        Ok((n, from))
    }
}
impl AsyncDatagram for AsyncIo {
    fn poll_readable(&mut self, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.0.borrow_mut();
        state.polled += 1;
        if state.received.is_empty() {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
}
#[derive(Clone)]
struct SharedClock(std::rc::Rc<std::cell::RefCell<VirtualClock>>);
impl SharedClock {
    fn new() -> Self {
        Self(std::rc::Rc::new(std::cell::RefCell::new(clock())))
    }
    fn advance(&self, duration: Duration) {
        self.0.borrow_mut().advance(duration).unwrap();
    }
    fn set_wall(&self, wall: Timestamp) {
        self.0.borrow_mut().set_wall(wall);
    }
}
impl Clock for SharedClock {
    fn wall(&self) -> Result<Timestamp, TimeError> {
        self.0.borrow().wall()
    }
    fn monotonic(&self) -> Result<Monotonic, TimeError> {
        self.0.borrow().monotonic()
    }
}
fn timers() -> (TimerSet, TimerHandle) {
    let budget = Budget::root(Quota::new(1 << 20, 16, 16, 32, 16, 4), 2).unwrap();
    let set = TimerSet::new(16, Monotonic::from_micros(0), budget).unwrap();
    let handle = set.handle();
    (set, handle)
}
fn poll_once<F: Future>(fut: &mut Pin<Box<F>>) -> Poll<F::Output> {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    fut.as_mut().poll(&mut cx)
}

#[test]
fn pump_drives_requests_replies_and_consensus() {
    let (_timers, handle) = timers();
    let clock = SharedClock::new();
    let io = AsyncIo::default();
    let probe = io.clone();
    let mut pump = Pump::new(setup(&servers()).unwrap(), clock, io, handle);
    for _ in 0..3 {
        let mut fut = Box::pin(pump.turn());
        assert!(matches!(
            poll_once(&mut fut),
            Poll::Ready(Ok(Progress::Sent))
        ));
    }
    // All requests are outstanding, so the fourth turn parks on socket and
    // timer readiness.
    let mut fut = Box::pin(pump.turn());
    assert!(poll_once(&mut fut).is_pending());
    for i in 0..3 {
        {
            let mut state = probe.0.borrow_mut();
            let (endpoint, request) = state.sent[i];
            state.received.push_back((endpoint, response(&request)));
        }
        assert_eq!(
            poll_once(&mut fut),
            Poll::Ready(Ok(if i == 2 {
                Progress::Consensus
            } else {
                Progress::Sample
            })),
            "reply {i}"
        );
        if i < 2 {
            drop(fut);
            fut = Box::pin(pump.turn());
            assert!(poll_once(&mut fut).is_pending());
        }
    }
    drop(fut);
    assert_eq!(pump.adjusted().unwrap().millis(), 1_001_000);
    assert_eq!(probe.0.borrow().sent.len(), 3);
}

#[test]
fn pump_waits_on_timers_for_timeouts_and_retries() {
    let (mut timers, handle) = timers();
    let clock = SharedClock::new();
    let io = AsyncIo::default();
    let probe = io.clone();
    let mut pump = Pump::new(setup(&servers()).unwrap(), clock.clone(), io, handle);
    for _ in 0..3 {
        let mut fut = Box::pin(pump.turn());
        assert!(matches!(
            poll_once(&mut fut),
            Poll::Ready(Ok(Progress::Sent))
        ));
    }
    let mut fut = Box::pin(pump.turn());
    assert!(poll_once(&mut fut).is_pending());
    clock.advance(SECOND);
    timers.advance(clock.monotonic().unwrap()).unwrap();
    assert!(poll_once(&mut fut).is_pending());
    clock.advance(2 * SECOND);
    timers.advance(clock.monotonic().unwrap()).unwrap();
    assert_eq!(poll_once(&mut fut), Poll::Ready(Ok(Progress::TimedOut)));
    drop(fut);
    for _ in 0..2 {
        let mut fut = Box::pin(pump.turn());
        assert!(matches!(
            poll_once(&mut fut),
            Poll::Ready(Ok(Progress::TimedOut))
        ));
    }
    // The first source now waits for its one-second retry deadline.
    let mut fut = Box::pin(pump.turn());
    assert!(poll_once(&mut fut).is_pending());
    clock.advance(SECOND);
    clock.set_wall(Timestamp::from_millis(1_002_000));
    timers.advance(clock.monotonic().unwrap()).unwrap();
    assert_eq!(poll_once(&mut fut), Poll::Ready(Ok(Progress::Sent)));
    assert_eq!(probe.0.borrow().sent.len(), 4);
    // A retry uses a fresh wall-clock origin stamp.
    assert_ne!(
        probe.0.borrow().sent[0].1[40..48],
        probe.0.borrow().sent[3].1[40..48]
    );
}

#[test]
fn pump_bounds_receives_per_turn_and_flags_drain_continuation() {
    let (_timers, handle) = timers();
    let clock = SharedClock::new();
    let io = AsyncIo::default();
    let probe = io.clone();
    let mut pump = Pump::new(setup(&servers()).unwrap(), clock, io, handle);
    for _ in 0..3 {
        let mut fut = Box::pin(pump.turn());
        assert!(matches!(
            poll_once(&mut fut),
            Poll::Ready(Ok(Progress::Sent))
        ));
    }
    {
        let mut state = probe.0.borrow_mut();
        for _ in 0..(MAX_RECEIVES_PER_TURN * 2 + 8) {
            state
                .received
                .push_back((SocketAddr::from(([192, 0, 2, 99], 123)), vec![0; 48]));
        }
    }
    for expected in [
        MAX_RECEIVES_PER_TURN * 2 + 8 - MAX_RECEIVES_PER_TURN,
        MAX_RECEIVES_PER_TURN * 2 + 8 - MAX_RECEIVES_PER_TURN * 2,
        0,
    ] {
        let mut fut = Box::pin(pump.turn());
        assert_eq!(poll_once(&mut fut), Poll::Ready(Ok(Progress::Ignored)));
        assert_eq!(probe.0.borrow().received.len(), expected);
    }
    // Socket readiness was polled once; continuation turns skip it so no
    // buffered datagram is stranded behind a consumed edge-triggered event.
    assert_eq!(probe.0.borrow().polled, 1);
    let mut fut = Box::pin(pump.turn());
    assert!(poll_once(&mut fut).is_pending());
    assert_eq!(probe.0.borrow().polled, 2);
}

#[test]
fn pump_reports_stop_and_timer_closure() {
    let (_timers, handle) = timers();
    let clock = SharedClock::new();
    let io = AsyncIo::default();
    let mut pump = Pump::new(setup(&servers()).unwrap(), clock, io, handle);
    pump.supervisor_mut().stop();
    let mut fut = Box::pin(pump.turn());
    assert_eq!(poll_once(&mut fut), Poll::Ready(Ok(Progress::Stopped)));

    let (timers, handle) = timers();
    let clock = SharedClock::new();
    let io = AsyncIo::default();
    let mut pump = Pump::new(setup(&servers()).unwrap(), clock, io, handle);
    for _ in 0..3 {
        let mut fut = Box::pin(pump.turn());
        assert!(matches!(
            poll_once(&mut fut),
            Poll::Ready(Ok(Progress::Sent))
        ));
    }
    drop(timers);
    let mut fut = Box::pin(pump.turn());
    assert_eq!(
        poll_once(&mut fut),
        Poll::Ready(Err(Error::Runtime(RuntimeError::Closed)))
    );
}

#[test]
fn reactor_udp_registers_and_delivers_loopback_datagrams() {
    let mut reactor = Reactor::new(4).unwrap();
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = receiver.local_addr().unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut io = ReactorUdp::new(receiver, reactor.handle()).unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(io.poll_readable(&mut cx), Poll::Pending));
    sender.send_to(&[7; 48], address).unwrap();
    assert!(reactor.wait(Some(Duration::from_secs(2))).unwrap() >= 1);
    assert!(matches!(io.poll_readable(&mut cx), Poll::Ready(Ok(()))));
    let mut buffer = [0u8; 49];
    let (length, from) = io.receive(&mut buffer).unwrap();
    assert_eq!(length, 48);
    assert_eq!(from, sender.local_addr().unwrap());
    assert_eq!(&buffer[..48], &[7; 48]);
    assert_eq!(
        io.receive(&mut buffer).err().unwrap().kind(),
        io::ErrorKind::WouldBlock
    );
    assert!(matches!(io.poll_readable(&mut cx), Poll::Pending));
    let token = io.token();
    drop(io);
    assert!(matches!(
        reactor.handle().poll_ready(token, &mut cx),
        Poll::Ready(Err(_))
    ));
}
