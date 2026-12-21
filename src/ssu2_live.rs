//! Live SSU2 UDP loopback runtime: mio UDP socket + token/retry handshake +
//! packet data phase + bounded I2NP fragmentation/reassembly/recovery.
use crate::{
    engine::{Error as EngineError, RouterEngine},
    router::{Error as RouterError, Router},
};
use ghosts_i2p_core::{
    config::RouterConfig,
    encoding::{Limits, base64_encode, base64_encoded_len},
    time::{Clock, Monotonic, SystemClock, Timestamp},
    wire::{MessageId, RouterHash},
};
use ghosts_i2p_protocol::{
    i2np::{Error as I2npError, Format, Kind, Message},
    router_info::{BuildAddress, Options, RouterInfo, RouterInfoError, Transport, TransportKeys},
};
use ghosts_i2p_transport::{
    manager::{Error as ManagerError, Handle, Mode},
    ssu2::{
        blocks::{self, Block},
        fragments::{self, Reassembly},
        handshake::{Initiator, InitiatorReply, Responder, ResponderOptions, ResponderReply},
        packet::{MAX_BODY, Receiver},
        reachability::{RelayTable, TokenTable},
        recovery::Window,
        reliable::encode_ack,
    },
};
use mio::{Events, Interest, Poll, Token, net::UdpSocket};
use std::{
    collections::BTreeMap,
    fmt, io,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

fn b64(bytes: &[u8]) -> Result<String, Ssu2Error> {
    let cap = base64_encoded_len(bytes.len()).map_err(|_| Ssu2Error::Config)?;
    let mut out = vec![0u8; cap];
    let n = base64_encode(
        bytes,
        &mut out,
        Limits {
            input: bytes.len(),
            output: cap,
        },
    )
    .map_err(|_| Ssu2Error::Config)?;
    String::from_utf8(out[..n].to_vec()).map_err(|_| Ssu2Error::Config)
}
#[derive(Debug)]
pub enum Ssu2Error {
    Io(io::ErrorKind),
    Engine(EngineError),
    Router(RouterError),
    Manager(ManagerError),
    Protocol(I2npError),
    RouterInfo(RouterInfoError),
    Handshake,
    Packet,
    Config,
    Capacity,
    NotConnected,
    Entropy,
}
impl fmt::Display for Ssu2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SSU2 live: {self:?}")
    }
}
impl std::error::Error for Ssu2Error {}
impl From<io::Error> for Ssu2Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e.kind())
    }
}
impl From<EngineError> for Ssu2Error {
    fn from(e: EngineError) -> Self {
        Self::Engine(e)
    }
}
impl From<RouterError> for Ssu2Error {
    fn from(e: RouterError) -> Self {
        Self::Router(e)
    }
}
impl From<ManagerError> for Ssu2Error {
    fn from(e: ManagerError) -> Self {
        Self::Manager(e)
    }
}
impl From<I2npError> for Ssu2Error {
    fn from(e: I2npError) -> Self {
        Self::Protocol(e)
    }
}
impl From<RouterInfoError> for Ssu2Error {
    fn from(e: RouterInfoError) -> Self {
        Self::RouterInfo(e)
    }
}
impl From<ghosts_i2p_transport::ssu2::packet::Error> for Ssu2Error {
    fn from(_: ghosts_i2p_transport::ssu2::packet::Error) -> Self {
        Self::Packet
    }
}

#[derive(Debug, Clone)]
pub struct Ssu2Settings {
    pub listen: SocketAddr,
    pub advertised: Option<SocketAddr>,
    pub token: [u8; 8],
    pub padding: usize,
    pub max_datagram: usize,
}
impl Default for Ssu2Settings {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: None,
            token: [0x11; 8],
            padding: 0,
            max_datagram: 1200,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ssu2Received {
    pub peer: RouterHash,
    pub kind: Kind,
    pub id: MessageId,
    pub payload: Vec<u8>,
}

enum State {
    InitiatorWaitReply {
        initiator: Initiator,
        handle: Handle,
        remote_id: RouterHash,
    },
    ResponderWaitConfirmed {
        responder: Responder,
    },
    Data {
        window: Window,
        receiver: Receiver,
        reassembly: Reassembly,
        peer: RouterHash,
    },
}
struct Peer {
    state: State,
    last: Instant,
}
const TOKEN_UDP: Token = Token(1);

pub struct Ssu2Node {
    engine: RouterEngine,
    clock: SystemClock,
    poll: Poll,
    events: Events,
    socket: UdpSocket,
    listen_addr: SocketAddr,
    local_record: Vec<u8>,
    padding: usize,
    max_datagram: usize,
    peers: BTreeMap<SocketAddr, Peer>,
    by_peer: BTreeMap<RouterHash, SocketAddr>,
    received: Vec<Ssu2Received>,
    tokens: TokenTable,
    relays: RelayTable,
    remote_relay_tags: BTreeMap<RouterHash, u32>,
}
fn ensure_ssu2(
    router: &mut Router,
    host: IpAddr,
    port: u16,
    now: Timestamp,
) -> Result<Vec<u8>, Ssu2Error> {
    if port == 0 {
        return Err(Ssu2Error::Config);
    }
    let static_key = *router.encryption_key().public_key().as_bytes();
    let s = b64(&static_key)?;
    let intro: [u8; 32] =
        ghosts_i2p_crypto::modern::rng::random_array().map_err(|_| Ssu2Error::Entropy)?;
    let i = b64(&intro)?;
    let host_text = host.to_string();
    let port_text = port.to_string();
    let mut opts: Options<'_> = Options::new();
    opts.insert("caps", "BC");
    opts.insert("host", &host_text);
    opts.insert("i", &i);
    opts.insert("port", &port_text);
    opts.insert("s", &s);
    opts.insert("v", "2");
    let address = BuildAddress {
        cost: 3,
        expires: Timestamp::from_millis(0),
        transport: "SSU2",
        options: opts,
    };
    let info = RouterInfo::parse(router.descriptor()?)?;
    let published = info.published();
    let timestamp = if now > published {
        now
    } else {
        Timestamp::from_millis(published.millis().saturating_add(1))
    };
    let mut properties: Options<'_> = Options::new();
    properties.insert("router.version", "0.9.71");
    router.update(&[address], &properties, timestamp)?;
    Ok(router.descriptor()?.to_vec())
}

fn ack_block(receiver: &Receiver) -> Option<Vec<u8>> {
    let body = encode_ack(receiver.acknowledged()).ok()?;
    let mut out = vec![blocks::ACK];
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    Some(out)
}

fn window_max_body(max_datagram: usize) -> usize {
    max_datagram.saturating_sub(32).clamp(8, MAX_BODY)
}

fn pad_minimum(mut body: Vec<u8>) -> Result<Vec<u8>, Ssu2Error> {
    if body.len() < 8 {
        let pad = blocks::padding(8 - body.len()).map_err(|_| Ssu2Error::Packet)?;
        body.extend_from_slice(&pad);
    }
    Ok(body)
}

impl Ssu2Node {
    pub fn new(
        mut router: Router,
        config: &RouterConfig,
        settings: Ssu2Settings,
    ) -> Result<Self, Ssu2Error> {
        if config.network_id == 0
            || !(64..=1400).contains(&settings.max_datagram)
            || settings.padding > 1000
            || settings.token == [0; 8]
        {
            return Err(Ssu2Error::Config);
        }
        let clock = SystemClock::default();
        let wall = clock.wall().map_err(|_| Ssu2Error::Config)?;
        let mono = clock.monotonic().map_err(|_| Ssu2Error::Config)?;
        let mut socket = UdpSocket::bind(settings.listen)?;
        let listen_addr = socket.local_addr()?;
        let local_record = if let Some(advertised) = settings.advertised {
            let port = if advertised.port() == 0 {
                listen_addr.port()
            } else {
                advertised.port()
            };
            ensure_ssu2(&mut router, advertised.ip(), port, wall)?
        } else {
            let info = RouterInfo::parse(router.descriptor()?)?;
            let ok = info
                .addresses()
                .iter()
                .any(|a| a.transport == Transport::Ssu2 && a.check(wall).is_ok());
            if !ok {
                return Err(Ssu2Error::Config);
            }
            router.descriptor()?.to_vec()
        };
        let engine = RouterEngine::new(router, config, mono)?;
        let poll = Poll::new()?;
        let events = Events::with_capacity(64);
        poll.registry()
            .register(&mut socket, TOKEN_UDP, Interest::READABLE)?;
        Ok(Self {
            engine,
            clock,
            poll,
            events,
            socket,
            listen_addr,
            local_record,
            padding: settings.padding,
            max_datagram: settings.max_datagram,
            peers: BTreeMap::new(),
            by_peer: BTreeMap::new(),
            received: Vec::new(),
            tokens: TokenTable::new(),
            relays: RelayTable::new(),
            remote_relay_tags: BTreeMap::new(),
        })
    }
    fn intro_key(&self) -> Result<[u8; 32], Ssu2Error> {
        let info = RouterInfo::parse(&self.local_record)?;
        let checked = info
            .addresses()
            .iter()
            .find_map(|a| {
                if a.transport != Transport::Ssu2 {
                    return None;
                }
                a.check(Timestamp::from_millis(0)).ok()
            })
            .ok_or(Ssu2Error::Config)?;
        match checked.keys {
            TransportKeys::Ssu2 { intro_key, .. } => Ok(intro_key),
            _ => Err(Ssu2Error::Config),
        }
    }
    pub fn listener_addr(&self) -> SocketAddr {
        self.listen_addr
    }
    pub fn identity(&self) -> RouterHash {
        self.engine.identity()
    }
    pub fn descriptor(&self) -> &[u8] {
        &self.local_record
    }
    pub fn take_received(&mut self) -> Vec<Ssu2Received> {
        std::mem::take(&mut self.received)
    }
    pub fn established_peers(&self) -> Vec<RouterHash> {
        self.peers
            .values()
            .filter_map(|p| {
                if let State::Data { peer, .. } = p.state {
                    Some(peer)
                } else {
                    None
                }
            })
            .collect()
    }
    fn wall(&self) -> Result<Timestamp, Ssu2Error> {
        self.clock.wall().map_err(|_| Ssu2Error::Config)
    }
    fn mono(&self) -> Result<Monotonic, Ssu2Error> {
        self.clock.monotonic().map_err(|_| Ssu2Error::Config)
    }
    fn intro_used(&self) -> Result<(), Ssu2Error> {
        let _ = self.intro_key()?;
        Ok(())
    }

    pub fn connect(
        &mut self,
        remote_record: Vec<u8>,
        target: SocketAddr,
    ) -> Result<RouterHash, Ssu2Error> {
        let wall = self.wall()?;
        let mono = self.mono()?;
        let info = RouterInfo::parse(&remote_record)?;
        info.verify_envelope(
            self.engine.network(),
            wall,
            Duration::from_secs(90 * 60),
            Duration::from_secs(120),
        )?;
        let remote_id = RouterHash::from_bytes(*info.identity().ident_hash().as_bytes());
        let handle = self.engine.reserve_session(remote_id, Mode::Ssu2, mono)?;
        let (initiator, request) = Initiator::start(
            self.engine.encryption_key(),
            &self.local_record,
            &remote_record,
            self.engine.network(),
            wall,
            [0; 8],
            self.padding,
        )
        .map_err(|_| Ssu2Error::Handshake)?;
        self.socket.send_to(&request, target)?;
        self.peers.insert(
            target,
            Peer {
                state: State::InitiatorWaitReply {
                    initiator,
                    handle,
                    remote_id,
                },
                last: Instant::now(),
            },
        );
        Ok(remote_id)
    }
    pub fn send_i2np(&mut self, peer: RouterHash, message: &Message<'_>) -> Result<(), Ssu2Error> {
        let Some(&addr) = self.by_peer.get(&peer) else {
            return Err(Ssu2Error::NotConnected);
        };
        let mono = self.mono()?;
        let limit = self.max_datagram.saturating_sub(128).clamp(12, MAX_BODY);
        let parts = fragments::fragment(message, limit).map_err(|_| Ssu2Error::Packet)?;
        let Some(entry) = self.peers.get_mut(&addr) else {
            return Err(Ssu2Error::NotConnected);
        };
        let State::Data {
            window, receiver, ..
        } = &mut entry.state
        else {
            return Err(Ssu2Error::NotConnected);
        };
        let ack = ack_block(receiver);
        let max_body = window_max_body(self.max_datagram);
        for (index, part) in parts.into_iter().enumerate() {
            let mut body = part.to_vec();
            if index == 0
                && let Some(ack) = &ack
                && body.len() + ack.len() <= max_body
            {
                body.extend_from_slice(ack);
            }
            let body = pad_minimum(body)?;
            let packet = window.send(&body, mono).map_err(|_| Ssu2Error::Packet)?;
            self.socket.send_to(&packet, addr)?;
        }
        Ok(())
    }

    pub fn outstanding_packets(&self, peer: &RouterHash) -> Option<usize> {
        let addr = self.by_peer.get(peer)?;
        let peer = self.peers.get(addr)?;
        match &peer.state {
            State::Data { window, .. } => Some(window.outstanding()),
            _ => None,
        }
    }
    /// Ask an established peer to reserve a relay tag for this router.
    pub fn request_relay_tag(&mut self, peer: &RouterHash) -> Result<(), Ssu2Error> {
        let Some(&addr) = self.by_peer.get(peer) else {
            return Err(Ssu2Error::NotConnected);
        };
        let mono = self.mono()?;
        let Some(entry) = self.peers.get_mut(&addr) else {
            return Err(Ssu2Error::NotConnected);
        };
        let State::Data { window, .. } = &mut entry.state else {
            return Err(Ssu2Error::NotConnected);
        };
        let body = pad_minimum(blocks::relay_tag_request())?;
        let packet = window
            .send_control(&body, mono)
            .map_err(|_| Ssu2Error::Packet)?;
        self.socket.send_to(&packet, addr)?;
        Ok(())
    }

    pub fn relay_tag(&self, peer: &RouterHash) -> Option<u32> {
        self.remote_relay_tags.get(peer).copied()
    }

    pub fn relay_reservations(&self) -> usize {
        self.relays.len()
    }

    pub fn token_count(&self) -> usize {
        self.tokens.len()
    }
    pub fn send_data(
        &mut self,
        peer: RouterHash,
        id: MessageId,
        payload: &[u8],
    ) -> Result<(), Ssu2Error> {
        let wall = self.wall()?;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let mut body = Vec::new();
        body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        body.extend_from_slice(payload);
        let message = Message::new(Kind::Data, id, expires, &body)?;
        self.send_i2np(peer, &message)
    }
    fn accept_transport(
        &mut self,
        peer: RouterHash,
        bytes: &[u8],
        wall: Timestamp,
    ) -> Result<(), Ssu2Error> {
        let message = Message::parse(Format::Transport, bytes)?;
        let _ = message.decode(wall)?;
        self.received.push(Ssu2Received {
            peer,
            kind: message.kind(),
            id: message.id(),
            payload: message.payload().to_vec(),
        });
        Ok(())
    }
    fn process_datagram(&mut self, addr: SocketAddr, packet: &[u8]) -> Result<(), Ssu2Error> {
        let wall = self.wall()?;
        let mono = self.mono()?;
        if packet.len() > self.max_datagram {
            return Err(Ssu2Error::Capacity);
        }
        if let Some(Peer { state, .. }) = self.peers.remove(&addr) {
            let (next, result) = match state {
                State::InitiatorWaitReply {
                    mut initiator,
                    handle,
                    remote_id,
                } => match initiator.open_reply(packet, wall) {
                    Ok(InitiatorReply::Retry(request)) => {
                        self.socket.send_to(&request, addr)?;
                        (
                            Some(State::InitiatorWaitReply {
                                initiator,
                                handle,
                                remote_id,
                            }),
                            Ok(()),
                        )
                    }
                    Ok(InitiatorReply::Confirmed {
                        packet: confirmed,
                        established,
                    }) => {
                        self.socket.send_to(&confirmed, addr)?;
                        let r = (|| -> Result<State, Ssu2Error> {
                            self.engine.establish_session(handle, remote_id, mono)?;
                            let (sender, receiver) = established.data_phase();
                            let window = Window::new(sender, window_max_body(self.max_datagram))
                                .map_err(|_| Ssu2Error::Config)?;
                            let reassembly =
                                Reassembly::new(64, 256 * 1024).map_err(|_| Ssu2Error::Capacity)?;
                            self.by_peer.insert(remote_id, addr);
                            Ok(State::Data {
                                window,
                                receiver,
                                reassembly,
                                peer: remote_id,
                            })
                        })();
                        match r {
                            Ok(s) => (Some(s), Ok(())),
                            Err(e) => (None, Err(e)),
                        }
                    }
                    Err(_) => (None, Err(Ssu2Error::Handshake)),
                },
                State::ResponderWaitConfirmed { responder } => match responder.finish(packet, wall)
                {
                    Ok(established) => {
                        let r = (|| -> Result<(RouterHash, State), Ssu2Error> {
                            let remote_id = established.remote_id();
                            let handle =
                                self.engine.reserve_session(remote_id, Mode::Ssu2, mono)?;
                            self.engine.establish_session(handle, remote_id, mono)?;
                            let (sender, receiver) = established.data_phase();
                            let window = Window::new(sender, window_max_body(self.max_datagram))
                                .map_err(|_| Ssu2Error::Config)?;
                            let reassembly =
                                Reassembly::new(64, 256 * 1024).map_err(|_| Ssu2Error::Capacity)?;
                            self.by_peer.insert(remote_id, addr);
                            Ok((
                                remote_id,
                                State::Data {
                                    window,
                                    receiver,
                                    reassembly,
                                    peer: remote_id,
                                },
                            ))
                        })();
                        match r {
                            Ok((_, s)) => (Some(s), Ok(())),
                            Err(e) => (None, Err(e)),
                        }
                    }
                    Err(_) => (None, Err(Ssu2Error::Handshake)),
                },
                State::Data {
                    mut window,
                    mut receiver,
                    mut reassembly,
                    peer,
                } => {
                    let mut keep = true;
                    let result = (|| -> Result<(), Ssu2Error> {
                        let opened = receiver.open(packet).map_err(|_| Ssu2Error::Packet)?;
                        let decoded =
                            blocks::decode(&opened.body).map_err(|_| Ssu2Error::Packet)?;
                        let mut i2np_bodies: Vec<(u8, Vec<u8>)> = Vec::new();
                        let mut controller: Vec<Vec<u8>> = Vec::new();
                        let mut had_payload = false;
                        for block in decoded {
                            match block {
                                Block::Ack(numbers) => {
                                    if let Ok(ack) = encode_ack(&numbers) {
                                        let _ = window.acknowledge(&ack, mono);
                                    }
                                }
                                Block::RelayTagRequest => {
                                    if let Ok(tag) = self.relays.reserve(peer, addr, mono) {
                                        controller.push(blocks::relay_tag(tag));
                                    }
                                }
                                Block::RelayTag(tag) => {
                                    if self.by_peer.get(&peer) == Some(&addr) {
                                        self.remote_relay_tags.insert(peer, tag);
                                    }
                                }
                                Block::PathChallenge(value) => {
                                    controller.push(blocks::path_response(value));
                                }
                                Block::I2np(body) => {
                                    had_payload = true;
                                    i2np_bodies.push((3, body.to_vec()));
                                }
                                Block::FirstFragment(body) => {
                                    had_payload = true;
                                    i2np_bodies.push((4, body.to_vec()));
                                }
                                Block::FollowOnFragment(body) => {
                                    had_payload = true;
                                    i2np_bodies.push((5, body.to_vec()));
                                }
                                Block::Termination { .. } => keep = false,
                                _ => {}
                            }
                        }
                        for (kind, body) in i2np_bodies {
                            if kind == 3 {
                                self.accept_transport(peer, &body, wall)?;
                            } else if let Some(complete) = reassembly
                                .push(kind, &body, mono, wall)
                                .map_err(|_| Ssu2Error::Packet)?
                            {
                                self.accept_transport(peer, &complete, wall)?;
                            }
                        }
                        if keep
                            && had_payload
                            && let Some(ack) = ack_block(&receiver)
                        {
                            let body = pad_minimum(ack)?;
                            let packet = window
                                .send_control(&body, mono)
                                .map_err(|_| Ssu2Error::Packet)?;
                            self.socket.send_to(&packet, addr)?;
                        }
                        for block in controller {
                            let body = pad_minimum(block)?;
                            let packet = window
                                .send_control(&body, mono)
                                .map_err(|_| Ssu2Error::Packet)?;
                            self.socket.send_to(&packet, addr)?;
                        }
                        Ok(())
                    })();
                    let next = if result.is_ok() && keep {
                        Some(State::Data {
                            window,
                            receiver,
                            reassembly,
                            peer,
                        })
                    } else {
                        None
                    };
                    (next, result)
                }
            };
            if let Some(state) = next {
                self.peers.insert(
                    addr,
                    Peer {
                        state,
                        last: Instant::now(),
                    },
                );
            } else if let Some(old) = self
                .by_peer
                .iter()
                .find_map(|(id, a)| (*a == addr).then_some(*id))
            {
                self.by_peer.remove(&old);
                self.remote_relay_tags.remove(&old);
            }
            return result;
        }
        let token = self
            .tokens
            .token_for(addr, mono)
            .map_err(|_| Ssu2Error::Config)?;
        let options = ResponderOptions::new(token);
        match Responder::accept(
            self.engine.encryption_key(),
            &self.local_record,
            packet,
            self.engine.network(),
            wall,
            &options,
        )
        .map_err(|_| Ssu2Error::Handshake)?
        {
            ResponderReply::Retry(retry) => {
                self.socket.send_to(&retry, addr)?;
            }
            ResponderReply::Created(responder, created) => {
                let _ = self.tokens.accept(token, addr, mono);
                self.socket.send_to(&created, addr)?;
                self.peers.insert(
                    addr,
                    Peer {
                        state: State::ResponderWaitConfirmed {
                            responder: *responder,
                        },
                        last: Instant::now(),
                    },
                );
            }
        }
        self.intro_used()?;
        Ok(())
    }
    pub fn poll_once(&mut self, timeout: Duration) -> Result<usize, Ssu2Error> {
        self.events.clear();
        self.poll.poll(&mut self.events, Some(timeout))?;
        let tokens: Vec<Token> = self.events.iter().map(|e| e.token()).collect();
        let mut count = 0;
        for token in tokens {
            if token != TOKEN_UDP {
                continue;
            }
            loop {
                let mut buffer = [0u8; 2048];
                match self.socket.recv_from(&mut buffer) {
                    Ok((n, addr)) => {
                        count += 1;
                        if n <= self.max_datagram {
                            let _ = self.process_datagram(addr, &buffer[..n]);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        let mono = self.mono()?;
        let mut retries = Vec::new();
        let mut failed = Vec::new();
        for (&addr, peer) in &mut self.peers {
            if let State::Data { window, .. } = &mut peer.state {
                match window.retry(mono) {
                    Ok(Some(packet)) => retries.push((addr, packet)),
                    Ok(None) => {}
                    Err(_) => failed.push(addr),
                }
            }
        }
        for (addr, packet) in retries {
            let _ = self.socket.send_to(&packet, addr);
        }
        for addr in failed {
            if let Some(peer) = self.peers.remove(&addr)
                && let State::Data { peer: id, .. } = peer.state
                && self.by_peer.get(&id) == Some(&addr)
            {
                self.by_peer.remove(&id);
            }
        }
        let now = Instant::now();
        let stale: Vec<SocketAddr> = self
            .peers
            .iter()
            .filter_map(|(a, p)| {
                let handshake = !matches!(p.state, State::Data { .. });
                (handshake && now.duration_since(p.last) > Duration::from_secs(10)).then_some(*a)
            })
            .collect();
        for addr in stale {
            self.peers.remove(&addr);
        }
        Ok(count)
    }
    pub fn run_until(
        &mut self,
        timeout: Duration,
        mut cond: impl FnMut(&Self) -> bool,
    ) -> Result<bool, Ssu2Error> {
        let start = Instant::now();
        loop {
            if cond(self) {
                return Ok(true);
            }
            if start.elapsed() >= timeout {
                return Ok(false);
            }
            self.poll_once(Duration::from_millis(5))?;
        }
    }
    pub fn shutdown(self) {
        self.engine.shutdown();
    }
}
