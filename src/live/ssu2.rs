//! Live SSU2 UDP transport embedded in the shared router event loop and
//! RouterEngine session manager.
use super::*;
use ghosts_i2p_protocol::router_info::TransportKeys;
use ghosts_i2p_transport::ssu2::{
    blocks::{self, Block},
    fragments::{self, Reassembly},
    handshake::{Initiator, InitiatorReply, Responder, ResponderOptions, ResponderReply},
    out_of_session::{self, Packets as OutOfSessionPackets},
    packet::{MAX_BODY, Receiver},
    proxy as socks5_udp,
    reachability::{PeerTests, ReachStatus, Reachability, RelayTable, TokenTable},
    recovery::Window,
    reliable::encode_ack,
};

const SSU2_MAX_DATAGRAM: usize = 1200;
const SSU2_PROXY_RETRY: Duration = Duration::from_secs(1);
const SSU2_PROXY_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PROXY_CONTROL_BUFFER: usize = 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ssu2ProxyStage {
    Disconnected,
    Connecting,
    Greeting,
    Associate,
    Ready,
}

struct Ssu2ProxyState {
    endpoint: SocketAddr,
    stream: Option<TcpStream>,
    stage: Ssu2ProxyStage,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
    write_offset: usize,
    relay: Option<SocketAddr>,
    retry_at: Instant,
    started: Instant,
}

impl Ssu2ProxyState {
    fn new(endpoint: SocketAddr) -> Self {
        Self {
            endpoint,
            stream: None,
            stage: Ssu2ProxyStage::Disconnected,
            read_buf: Vec::new(),
            write_buf: Vec::new(),
            write_offset: 0,
            relay: None,
            retry_at: Instant::now(),
            started: Instant::now(),
        }
    }

    fn fail(&mut self, now: Instant) -> bool {
        let was_ready = self.stage == Ssu2ProxyStage::Ready;
        self.stream = None;
        self.relay = None;
        self.stage = Ssu2ProxyStage::Disconnected;
        self.read_buf.clear();
        self.write_buf.clear();
        self.write_offset = 0;
        self.retry_at = now + SSU2_PROXY_RETRY;
        was_ready
    }
}

pub(super) fn parse_ssu2_proxy_endpoint(value: &str) -> Result<SocketAddr, LiveError> {
    if value.is_empty()
        || value.len() > 2048
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(LiveError::Config);
    }
    let mut url = Url::default();
    if !url.parse(value)
        || !matches!(url.schema.as_str(), "socks" | "socks5")
        || url.host.is_empty()
        || url.host.len() > 253
        || (!url.path.is_empty() && url.path != "/")
        || url.has_query
        || !url.frag.is_empty()
        || !url.user.is_empty()
        || !url.pass.is_empty()
    {
        return Err(LiveError::Config);
    }
    let port = if url.port == 0 { 1080 } else { url.port };
    let endpoint = (url.host.as_str(), port)
        .to_socket_addrs()
        .map_err(|_| LiveError::Config)?
        .next()
        .ok_or(LiveError::Config)?;
    if endpoint.ip().is_unspecified() || endpoint.port() == 0 {
        return Err(LiveError::Config);
    }
    Ok(endpoint)
}

fn resolve_proxy_associate(
    address: socks5_udp::AssociateAddress,
    fallback_ip: IpAddr,
) -> Option<SocketAddr> {
    let mut endpoint = match address {
        socks5_udp::AssociateAddress::Ip(address) => address,
        socks5_udp::AssociateAddress::Domain(host, port) => {
            if port == 0 {
                return None;
            }
            (host.as_str(), port)
                .to_socket_addrs()
                .ok()?
                .find(|address| address.port() != 0 && !address.ip().is_unspecified())?
        }
    };
    if endpoint.port() == 0 {
        return None;
    }
    if endpoint.ip().is_unspecified() {
        endpoint.set_ip(fallback_ip);
    }
    Some(endpoint)
}

fn flush_proxy_write(proxy: &mut Ssu2ProxyState) -> bool {
    let Some(stream) = proxy.stream.as_mut() else {
        return false;
    };
    while proxy.write_offset < proxy.write_buf.len() {
        match stream.write(&proxy.write_buf[proxy.write_offset..]) {
            Ok(0) => return false,
            Ok(n) => proxy.write_offset += n,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => return true,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    proxy.write_buf.clear();
    proxy.write_offset = 0;
    true
}

fn start_proxy_connect(proxy: &mut Ssu2ProxyState, poll: &Poll) -> Result<(), LiveError> {
    proxy.stream = None;
    proxy.relay = None;
    proxy.stage = Ssu2ProxyStage::Disconnected;
    proxy.read_buf.clear();
    proxy.write_buf.clear();
    proxy.write_offset = 0;
    proxy.started = Instant::now();
    match TcpStream::connect(proxy.endpoint) {
        Ok(mut stream) => {
            if stream.set_nodelay(true).is_err() {
                proxy.retry_at = Instant::now() + SSU2_PROXY_RETRY;
                return Ok(());
            }
            poll.registry().register(
                &mut stream,
                TOKEN_SSU2_PROXY_TCP,
                Interest::READABLE | Interest::WRITABLE,
            )?;
            proxy.write_buf.extend_from_slice(&socks5_udp::GREETING);
            proxy.stream = Some(stream);
            proxy.stage = Ssu2ProxyStage::Connecting;
        }
        Err(_) => {
            proxy.retry_at = Instant::now() + SSU2_PROXY_RETRY;
        }
    }
    Ok(())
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

fn pad_minimum(mut body: Vec<u8>) -> Result<Vec<u8>, LiveError> {
    if body.len() < 8 {
        let pad = blocks::padding(8 - body.len())?;
        body.extend_from_slice(&pad);
    }
    Ok(body)
}

const MAX_RELAY_STATE: usize = 128;
const MAX_PEER_TEST_STATE: usize = 64;
const PEER_TEST_SKEW_SECONDS: u64 = 60;

fn random_u32() -> Result<u32, LiveError> {
    let bytes: [u8; 4] =
        ghosts_i2p_crypto::modern::rng::random_array().map_err(|_| LiveError::Entropy)?;
    Ok(u32::from_be_bytes(bytes))
}

fn nonce_connection(nonce: u32) -> [u8; 8] {
    let bytes = nonce.to_be_bytes();
    let mut out = [0u8; 8];
    out[..4].copy_from_slice(&bytes);
    out[4..].copy_from_slice(&bytes);
    out
}

fn endpoint_body(endpoint: SocketAddr) -> Vec<u8> {
    let mut body = endpoint.port().to_be_bytes().to_vec();
    match endpoint.ip() {
        IpAddr::V4(ip) => body.extend_from_slice(&ip.octets()),
        IpAddr::V6(ip) => body.extend_from_slice(&ip.octets()),
    }
    body
}

fn parse_endpoint_slice(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() != 6 && bytes.len() != 18 {
        return None;
    }
    let port = u16::from_be_bytes([bytes[0], bytes[1]]);
    match bytes.len() {
        6 => {
            let ip: [u8; 4] = bytes[2..].try_into().ok()?;
            Some(SocketAddr::from((std::net::Ipv4Addr::from(ip), port)))
        }
        18 => {
            let ip: [u8; 16] = bytes[2..].try_into().ok()?;
            Some(SocketAddr::from((std::net::Ipv6Addr::from(ip), port)))
        }
        _ => None,
    }
}

fn peer_test_base_len(signed_data: &[u8]) -> Option<usize> {
    if signed_data.len() < 10 || signed_data[0] != 2 {
        return None;
    }
    let address_len = usize::from(signed_data[9]);
    if address_len != 6 && address_len != 18 {
        return None;
    }
    let end = 10usize.checked_add(address_len)?;
    (signed_data.len() > end).then_some(end)
}

fn peer_test_nonce(signed_data: &[u8]) -> Option<u32> {
    let bytes: [u8; 4] = signed_data.get(1..5)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn relay_response_data(
    nonce: u32,
    timestamp: u32,
    version: u8,
    endpoint: Option<SocketAddr>,
) -> Vec<u8> {
    let mut data = Vec::with_capacity(10 + 18);
    data.extend_from_slice(&nonce.to_be_bytes());
    data.extend_from_slice(&timestamp.to_be_bytes());
    data.push(version);
    match endpoint {
        Some(endpoint) => {
            let body = endpoint_body(endpoint);
            data.push(body.len() as u8);
            data.extend_from_slice(&body);
        }
        None => data.push(0),
    }
    data
}

fn local_ssu2_info(
    record: &[u8],
    wall: Timestamp,
    listen: SocketAddr,
    check_reserved: bool,
) -> Result<([u8; 32], SocketAddr), LiveError> {
    let info = RouterInfo::parse(record)?;
    for address in info.addresses() {
        if address.transport != Transport::Ssu2 {
            continue;
        }
        let checked = address
            .check_with_reserved_policy(wall, check_reserved)
            .map_err(|_| LiveError::Address)?;
        if let TransportKeys::Ssu2 { intro_key, .. } = checked.keys {
            let endpoint = if listen.ip().is_unspecified() {
                checked.endpoint.ok_or(LiveError::Address)?
            } else {
                listen
            };
            return Ok((intro_key, endpoint));
        }
    }
    Err(LiveError::Address)
}

fn router_intro_key(record: &[u8], wall: Timestamp, check_reserved: bool) -> Option<[u8; 32]> {
    let info = RouterInfo::parse(record).ok()?;
    for address in info.addresses() {
        if address.transport != Transport::Ssu2 {
            continue;
        }
        let checked = address
            .check_with_reserved_policy(wall, check_reserved)
            .ok()?;
        if let TransportKeys::Ssu2 { intro_key, .. } = checked.keys {
            return Some(intro_key);
        }
    }
    None
}

fn router_peer_test_supported(
    record: &[u8],
    wall: Timestamp,
    ipv6: Option<bool>,
    check_reserved: bool,
) -> bool {
    let Ok(info) = RouterInfo::parse(record) else {
        return false;
    };
    for address in info.addresses() {
        if address.transport != Transport::Ssu2 {
            continue;
        }
        let Ok(checked) = address.check_with_reserved_policy(wall, check_reserved) else {
            continue;
        };
        if !checked.caps.testing {
            continue;
        }
        if let Some(v6) = ipv6
            && ((v6 && !checked.caps.ipv6) || (!v6 && !checked.caps.ipv4))
        {
            continue;
        }
        if let TransportKeys::Ssu2 { introducers, .. } = checked.keys
            && (checked.endpoint.is_some() || !introducers.is_empty())
        {
            return true;
        }
    }
    false
}

fn send_control_to(
    runtime: &mut Ssu2Runtime,
    peer: &RouterHash,
    mut block: Vec<u8>,
    mono: Monotonic,
) -> Result<(), LiveError> {
    let addr = *runtime.by_peer.get(peer).ok_or(LiveError::NotConnected)?;
    if block.len() < 8 {
        let pad = blocks::padding(8 - block.len())?;
        block.extend_from_slice(&pad);
    }
    let packet = {
        let Some(entry) = runtime.peers.get_mut(&addr) else {
            return Err(LiveError::NotConnected);
        };
        let Ssu2PeerState::Data { window, .. } = &mut entry.state else {
            return Err(LiveError::NotConnected);
        };
        window.send_control(&block, mono)?
    };
    runtime.send_packet(&packet, addr)?;
    Ok(())
}

fn append_router_info(
    runtime: &Ssu2Runtime,
    engine: &mut RouterEngine,
    peer: &RouterHash,
    wall: Timestamp,
    payload: &mut Vec<u8>,
) {
    if let Ok(Some(record)) = engine.get_router(*peer, wall) {
        let capacity = runtime.max_datagram.saturating_sub(96).min(MAX_BODY);
        if let Ok(block) = blocks::router_info(&record, capacity)
            && payload.len() + block.len() <= capacity
        {
            payload.extend_from_slice(&block);
        }
    }
}

fn send_peer_test_out_of_session(
    runtime: &mut Ssu2Runtime,
    remote_intro: &[u8; 32],
    network: u8,
    destination: SocketAddr,
    nonce: u32,
    message: u8,
    address: Option<SocketAddr>,
    signed_data: &[u8],
    wall: Timestamp,
) -> Result<(), LiveError> {
    let seconds = u32::try_from((wall.millis().saturating_add(500)) / 1000).unwrap_or(u32::MAX);
    let mut payload = blocks::datetime(seconds);
    if let Some(address) = address {
        payload.extend_from_slice(&blocks::address(address));
    }
    payload.extend_from_slice(&blocks::peer_test(message, 0, None, signed_data)?);
    let connection = nonce_connection(nonce);
    let source = std::array::from_fn(|i| !connection[i]);
    let packet = out_of_session::encode_peer_test(
        remote_intro,
        network,
        connection,
        source,
        random_u32()?,
        &payload,
    )?;
    runtime.send_packet(&packet, destination)?;
    Ok(())
}

fn send_hole_punch_out_of_session(
    runtime: &mut Ssu2Runtime,
    remote_intro: &[u8; 32],
    network: u8,
    destination: SocketAddr,
    nonce: u32,
    address: SocketAddr,
    relay_response: &[u8],
    wall: Timestamp,
) -> Result<(), LiveError> {
    let seconds = u32::try_from((wall.millis().saturating_add(500)) / 1000).unwrap_or(u32::MAX);
    let mut payload = blocks::datetime(seconds);
    payload.extend_from_slice(&blocks::address(address));
    payload.extend_from_slice(relay_response);
    let connection = nonce_connection(nonce);
    let source = std::array::from_fn(|i| !connection[i]);
    let token: [u8; 8] =
        ghosts_i2p_crypto::modern::rng::random_array().map_err(|_| LiveError::Entropy)?;
    let packet = out_of_session::encode_hole_punch(
        remote_intro,
        network,
        connection,
        source,
        token,
        random_u32()?,
        &payload,
    )?;
    runtime.send_packet(&packet, destination)?;
    Ok(())
}

fn verify_router_signature(record: &[u8], message: &[u8], signature: &[u8]) -> bool {
    RouterInfo::parse(record)
        .is_ok_and(|info| info.identity().verify(message, signature).unwrap_or(false))
}

enum Ssu2PeerState {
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
        handle: Handle,
    },
}

struct Ssu2Peer {
    state: Ssu2PeerState,
    last: Instant,
}

struct RelayPending {
    alice: RouterHash,
    started: Instant,
}

struct RelayClientSession {
    bob: RouterHash,
    charlie: RouterHash,
    started: Instant,
    hole_punch: bool,
}

struct PendingPeerTest {
    bob: RouterHash,
    charlie: Option<RouterHash>,
    msg5_signed: Option<Vec<u8>>,
    charlie_endpoint: Option<SocketAddr>,
    got5: bool,
    started: Instant,
}

struct PeerTestRelay {
    alice: RouterHash,
    started: Instant,
}

struct CharliePeerTest {
    intro_key: [u8; 32],
    started: Instant,
}

pub(super) struct Ssu2Runtime {
    socket: mio::net::UdpSocket,
    listen_addr: SocketAddr,
    peers: BTreeMap<SocketAddr, Ssu2Peer>,
    by_peer: BTreeMap<RouterHash, SocketAddr>,
    tokens: TokenTable,
    relays: RelayTable,
    remote_relay_tags: BTreeMap<RouterHash, u32>,
    peer_tests: PeerTests,
    reachability: Reachability,
    pending_paths: BTreeMap<u32, [u8; 8]>,
    relay_pending: BTreeMap<u32, RelayPending>,
    relay_sessions: BTreeMap<u32, RelayClientSession>,
    peer_test_pending: BTreeMap<u32, PendingPeerTest>,
    peer_test_relay: BTreeMap<u32, PeerTestRelay>,
    charlie_peer_tests: BTreeMap<u32, CharliePeerTest>,
    pending_connects: Vec<(RouterHash, SocketAddr, [u8; 8])>,
    last_relay_response: Option<(u32, u8, Option<SocketAddr>)>,
    last_peer_test_result: Option<(u32, u8)>,
    hole_punch_count: usize,
    max_datagram: usize,
    forced_firewalled4: bool,
    forced_firewalled6: bool,
    proxy: Option<Ssu2ProxyState>,
}

impl Ssu2Runtime {
    pub(super) fn new(
        socket: mio::net::UdpSocket,
        listen_addr: SocketAddr,
        max_datagram: usize,
        forced_firewalled4: bool,
        forced_firewalled6: bool,
        proxy: Option<SocketAddr>,
    ) -> Result<Self, LiveError> {
        if !(SSU2_MAX_DATAGRAM..=1500).contains(&max_datagram) {
            return Err(LiveError::Config);
        }
        let max_datagram = if proxy.is_some() {
            max_datagram.saturating_sub(socks5_udp::MAX_UDP_OVERHEAD)
        } else {
            max_datagram
        };
        Ok(Self {
            socket,
            listen_addr,
            peers: BTreeMap::new(),
            by_peer: BTreeMap::new(),
            tokens: TokenTable::new(),
            relays: RelayTable::new(),
            remote_relay_tags: BTreeMap::new(),
            peer_tests: PeerTests::new(),
            reachability: Reachability::new(),
            pending_paths: BTreeMap::new(),
            relay_pending: BTreeMap::new(),
            relay_sessions: BTreeMap::new(),
            peer_test_pending: BTreeMap::new(),
            peer_test_relay: BTreeMap::new(),
            charlie_peer_tests: BTreeMap::new(),
            pending_connects: Vec::new(),
            last_relay_response: None,
            last_peer_test_result: None,
            hole_punch_count: 0,
            max_datagram,
            forced_firewalled4,
            forced_firewalled6,
            proxy: proxy.map(Ssu2ProxyState::new),
        })
    }

    pub(super) fn start_proxy(&mut self, poll: &Poll) -> Result<(), LiveError> {
        if let Some(proxy) = self.proxy.as_mut() {
            start_proxy_connect(proxy, poll)?;
        }
        Ok(())
    }

    fn proxy_ready(&self) -> Option<bool> {
        self.proxy
            .as_ref()
            .map(|proxy| proxy.stage == Ssu2ProxyStage::Ready)
    }

    fn send_packet(&mut self, packet: &[u8], target: SocketAddr) -> Result<(), LiveError> {
        if let Some(proxy) = self.proxy.as_ref() {
            if proxy.stage != Ssu2ProxyStage::Ready {
                return Err(LiveError::NotConfigured);
            }
            let relay = proxy.relay.ok_or(LiveError::NotConfigured)?;
            let wrapped = socks5_udp::encapsulate(packet, target).map_err(|_| LiveError::Config)?;
            self.socket.send_to(&wrapped, relay)?;
        } else {
            self.socket.send_to(packet, target)?;
        }
        Ok(())
    }

    fn drive_proxy_io(&mut self, readable: bool, writable: bool) -> bool {
        let now = Instant::now();
        let Some(proxy) = self.proxy.as_mut() else {
            return false;
        };
        if proxy.stream.is_none() || proxy.stage == Ssu2ProxyStage::Disconnected {
            return false;
        }
        let mut failed = false;
        if writable {
            if let Some(stream) = proxy.stream.as_ref() {
                match stream.take_error() {
                    Ok(Some(_)) | Err(_) => failed = true,
                    Ok(None) => {}
                }
            }
            if !failed && proxy.stage == Ssu2ProxyStage::Connecting {
                match proxy.stream.as_ref().map(|stream| stream.peer_addr()) {
                    Some(Ok(_)) => proxy.stage = Ssu2ProxyStage::Greeting,
                    Some(Err(error))
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::NotConnected
                        ) => {}
                    _ => failed = true,
                }
            }
            if !failed && !flush_proxy_write(proxy) {
                failed = true;
            }
        }
        if !failed
            && readable
            && let Some(stream) = proxy.stream.as_mut()
        {
            let mut buffer = [0u8; 256];
            loop {
                match stream.read(&mut buffer) {
                    Ok(0) => {
                        failed = true;
                        break;
                    }
                    Ok(n) => {
                        if proxy.read_buf.len() + n > MAX_PROXY_CONTROL_BUFFER {
                            failed = true;
                            break;
                        }
                        proxy.read_buf.extend_from_slice(&buffer[..n]);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                }
            }
        }
        if !failed && !proxy.read_buf.is_empty() {
            match proxy.stage {
                Ssu2ProxyStage::Greeting => {
                    match socks5_udp::parse_greeting_reply(&proxy.read_buf) {
                        Ok(Some(consumed)) => {
                            proxy.read_buf.drain(..consumed);
                            proxy.write_buf.clear();
                            proxy.write_offset = 0;
                            proxy
                                .write_buf
                                .extend_from_slice(&socks5_udp::associate_request());
                            proxy.stage = Ssu2ProxyStage::Associate;
                        }
                        Ok(None) => {}
                        Err(_) => failed = true,
                    }
                }
                Ssu2ProxyStage::Associate => {
                    match socks5_udp::parse_associate_reply(&proxy.read_buf) {
                        Ok(Some((consumed, address))) => {
                            let fallback = proxy.endpoint.ip();
                            match resolve_proxy_associate(address, fallback) {
                                Some(relay) => {
                                    proxy.read_buf.drain(..consumed);
                                    proxy.relay = Some(relay);
                                    proxy.stage = Ssu2ProxyStage::Ready;
                                }
                                None => failed = true,
                            }
                        }
                        Ok(None) => {}
                        Err(_) => failed = true,
                    }
                }
                Ssu2ProxyStage::Ready => proxy.read_buf.clear(),
                Ssu2ProxyStage::Disconnected | Ssu2ProxyStage::Connecting => {}
            }
        }
        if !failed && !flush_proxy_write(proxy) {
            failed = true;
        }
        if failed { proxy.fail(now) } else { false }
    }

    fn proxy_tick(&mut self, poll: &Poll, now: Instant) -> Result<bool, LiveError> {
        let Some(proxy) = self.proxy.as_mut() else {
            return Ok(false);
        };
        match proxy.stage {
            Ssu2ProxyStage::Disconnected => {
                if now >= proxy.retry_at {
                    start_proxy_connect(proxy, poll)?;
                }
                Ok(false)
            }
            Ssu2ProxyStage::Connecting | Ssu2ProxyStage::Greeting | Ssu2ProxyStage::Associate => {
                if now.duration_since(proxy.started) > SSU2_PROXY_TIMEOUT {
                    Ok(proxy.fail(now))
                } else {
                    Ok(false)
                }
            }
            Ssu2ProxyStage::Ready => Ok(false),
        }
    }
}

impl LiveNode {
    pub fn ssu2_listener_addr(&self) -> Option<SocketAddr> {
        self.ssu2.as_ref().map(|runtime| runtime.listen_addr)
    }

    /// Report SOCKS5 UDP ASSOCIATE status when `ssu2.proxy` is configured.
    pub fn ssu2_proxy_ready(&self) -> Option<bool> {
        self.ssu2.as_ref().and_then(Ssu2Runtime::proxy_ready)
    }

    pub fn ssu2_relay_tag(&self, peer: &RouterHash) -> Option<u32> {
        self.ssu2.as_ref()?.remote_relay_tags.get(peer).copied()
    }

    pub fn ssu2_reachability(&self, ipv6: bool) -> Option<ReachStatus> {
        let runtime = self.ssu2.as_ref()?;
        if (ipv6 && runtime.forced_firewalled6) || (!ipv6 && runtime.forced_firewalled4) {
            return Some(ReachStatus::Firewalled);
        }
        Some(runtime.reachability.status(ipv6))
    }

    pub fn ssu2_active_peer_tests(&self) -> Option<usize> {
        Some(self.ssu2.as_ref()?.peer_tests.len())
    }

    pub fn ssu2_last_relay_response(&self) -> Option<(u32, u8, Option<SocketAddr>)> {
        self.ssu2.as_ref()?.last_relay_response
    }

    pub fn ssu2_hole_punch_count(&self) -> usize {
        self.ssu2
            .as_ref()
            .map_or(0, |runtime| runtime.hole_punch_count)
    }

    pub fn ssu2_relay_reservations(&self) -> usize {
        self.ssu2.as_ref().map_or(0, |runtime| runtime.relays.len())
    }

    pub fn request_ssu2_relay_tag(&mut self, peer: &RouterHash) -> Result<(), LiveError> {
        if !self.ssu2_established_peers().contains(peer) {
            return Err(LiveError::NotConnected);
        }
        let mono = self.mono()?;
        let runtime = self.ssu2.as_mut().ok_or(LiveError::NotConfigured)?;
        send_control_to(runtime, peer, blocks::relay_tag_request(), mono)
    }

    pub fn ssu2_last_peer_test_result(&self) -> Option<(u32, u8)> {
        self.ssu2.as_ref()?.last_peer_test_result
    }

    pub fn ssu2_relay_hole_punch_seen(&self, nonce: u32) -> bool {
        self.ssu2
            .as_ref()
            .and_then(|runtime| runtime.relay_sessions.get(&nonce))
            .is_some_and(|session| session.hole_punch)
    }

    /// Send an authenticated PathChallenge to an established SSU2 peer. A
    /// matching PathResponse records a successful IPv4/IPv6 reachability probe.
    pub fn send_ssu2_path_challenge(&mut self, peer: &RouterHash) -> Result<(), LiveError> {
        let mono = self.mono()?;
        let runtime = self.ssu2.as_mut().ok_or(LiveError::NotConfigured)?;
        let addr = *runtime.by_peer.get(peer).ok_or(LiveError::NotConnected)?;
        let nonce = runtime
            .peer_tests
            .begin(*peer, addr, 0, mono)
            .map_err(|_| LiveError::Capacity)?;
        let tail: [u8; 4] =
            ghosts_i2p_crypto::modern::rng::random_array().map_err(|_| LiveError::Entropy)?;
        let mut value = [0u8; 8];
        value[..4].copy_from_slice(&nonce.to_be_bytes());
        value[4..].copy_from_slice(&tail);
        runtime.pending_paths.insert(nonce, value);
        let Some(entry) = runtime.peers.get_mut(&addr) else {
            return Err(LiveError::NotConnected);
        };
        let Ssu2PeerState::Data { window, .. } = &mut entry.state else {
            return Err(LiveError::NotConnected);
        };
        let body = pad_minimum(blocks::path_challenge(value))?;
        let packet = window.send_control(&body, mono)?;
        runtime.send_packet(&packet, addr)?;
        Ok(())
    }

    pub(super) fn ssu2_disconnect_peer(&mut self, peer: &RouterHash) -> bool {
        let mono = self.mono().ok();
        let handle = {
            let Some(runtime) = self.ssu2.as_mut() else {
                return false;
            };
            let Some(addr) = runtime.by_peer.remove(peer) else {
                return false;
            };
            match runtime.peers.remove(&addr) {
                Some(Ssu2Peer {
                    state: Ssu2PeerState::Data { handle, .. },
                    ..
                }) => Some(handle),
                Some(_) => None,
                None => None,
            }
        };
        if let (Some(handle), Some(mono)) = (handle, mono) {
            let _ = self.engine.disconnect_session(handle, mono);
        }
        true
    }

    pub fn ssu2_established_peers(&self) -> Vec<RouterHash> {
        let Some(runtime) = self.ssu2.as_ref() else {
            return Vec::new();
        };
        runtime
            .by_peer
            .iter()
            .filter_map(|(peer, addr)| {
                let entry = runtime.peers.get(addr)?;
                matches!(entry.state, Ssu2PeerState::Data { .. }).then_some(*peer)
            })
            .collect()
    }

    pub(super) fn ssu2_established_socket_endpoints(&self) -> Vec<(RouterHash, SocketAddr)> {
        let Some(runtime) = self.ssu2.as_ref() else {
            return Vec::new();
        };
        runtime
            .by_peer
            .iter()
            .filter_map(|(peer, addr)| {
                let entry = runtime.peers.get(addr)?;
                matches!(entry.state, Ssu2PeerState::Data { .. }).then_some((*peer, *addr))
            })
            .collect()
    }

    pub(super) fn ssu2_established_endpoints(&self) -> Vec<(RouterHash, IpAddr)> {
        let Some(runtime) = self.ssu2.as_ref() else {
            return Vec::new();
        };
        runtime
            .by_peer
            .iter()
            .filter_map(|(peer, addr)| {
                let entry = runtime.peers.get(addr)?;
                matches!(entry.state, Ssu2PeerState::Data { .. }).then_some((*peer, addr.ip()))
            })
            .collect()
    }

    pub(super) fn ssu2_handle(&self, peer: &RouterHash) -> Option<Handle> {
        let runtime = self.ssu2.as_ref()?;
        let addr = runtime.by_peer.get(peer)?;
        match &runtime.peers.get(addr)?.state {
            Ssu2PeerState::Data { handle, .. } => Some(*handle),
            _ => None,
        }
    }

    fn peer_test_signed_data(
        &self,
        bob: &RouterHash,
        nonce: u32,
        endpoint: SocketAddr,
        wall: Timestamp,
    ) -> Result<Vec<u8>, LiveError> {
        let mut data = Vec::new();
        data.push(2);
        data.extend_from_slice(&nonce.to_be_bytes());
        let seconds = u32::try_from(wall.seconds()).unwrap_or(u32::MAX);
        data.extend_from_slice(&seconds.to_be_bytes());
        let body = endpoint_body(endpoint);
        data.push(body.len() as u8);
        data.extend_from_slice(&body);
        let mut message = b"PeerTestValidate".to_vec();
        message.extend_from_slice(bob.as_bytes());
        message.extend_from_slice(&data);
        data.extend_from_slice(&self.engine.sign(&message));
        Ok(data)
    }

    pub fn start_ssu2_peer_test(&mut self, bob: &RouterHash) -> Result<u32, LiveError> {
        if self
            .ssu2
            .as_ref()
            .is_some_and(|runtime| runtime.proxy.is_some())
        {
            return Err(LiveError::NotConfigured);
        }
        if !self.ssu2_established_peers().contains(bob) {
            return Err(LiveError::NotConnected);
        }
        let wall = self.wall()?;
        let mono = self.mono()?;
        let listen = self
            .ssu2
            .as_ref()
            .ok_or(LiveError::NotConfigured)?
            .listen_addr;
        let (_, endpoint) =
            local_ssu2_info(&self.local_record, wall, listen, self.config.reservedrange)?;
        let mut nonce = 0;
        for _ in 0..8 {
            nonce = random_u32()?;
            if nonce != 0
                && !self
                    .ssu2
                    .as_ref()
                    .is_some_and(|runtime| runtime.peer_test_pending.contains_key(&nonce))
            {
                break;
            }
        }
        if nonce == 0 {
            return Err(LiveError::Entropy);
        }
        let signed_data = self.peer_test_signed_data(bob, nonce, endpoint, wall)?;
        let block = blocks::peer_test(1, 0, None, &signed_data)?;
        let runtime = self.ssu2.as_mut().ok_or(LiveError::NotConfigured)?;
        if runtime.peer_test_pending.len() >= MAX_PEER_TEST_STATE {
            return Err(LiveError::Capacity);
        }
        runtime.peer_test_pending.insert(
            nonce,
            PendingPeerTest {
                bob: *bob,
                charlie: None,
                msg5_signed: None,
                charlie_endpoint: None,
                got5: false,
                started: Instant::now(),
            },
        );
        if let Err(error) = send_control_to(runtime, bob, block, mono) {
            runtime.peer_test_pending.remove(&nonce);
            return Err(error);
        }
        Ok(nonce)
    }

    pub fn start_ssu2_relay(
        &mut self,
        bob: &RouterHash,
        charlie: &RouterHash,
        relay_tag: u32,
    ) -> Result<u32, LiveError> {
        if self
            .ssu2
            .as_ref()
            .is_some_and(|runtime| runtime.proxy.is_some())
        {
            return Err(LiveError::NotConfigured);
        }
        if relay_tag == 0
            || bob == charlie
            || bob == &self.identity()
            || charlie == &self.identity()
            || !self.ssu2_established_peers().contains(bob)
        {
            return Err(LiveError::Config);
        }
        let wall = self.wall()?;
        let mono = self.mono()?;
        let listen = self
            .ssu2
            .as_ref()
            .ok_or(LiveError::NotConfigured)?
            .listen_addr;
        let (_, endpoint) =
            local_ssu2_info(&self.local_record, wall, listen, self.config.reservedrange)?;
        let mut nonce = 0;
        for _ in 0..8 {
            nonce = random_u32()?;
            if nonce != 0
                && !self
                    .ssu2
                    .as_ref()
                    .is_some_and(|runtime| runtime.relay_sessions.contains_key(&nonce))
            {
                break;
            }
        }
        if nonce == 0 {
            return Err(LiveError::Entropy);
        }
        let timestamp = u32::try_from(wall.seconds()).unwrap_or(u32::MAX);
        let body = endpoint_body(endpoint);
        let mut base = Vec::new();
        base.extend_from_slice(&nonce.to_be_bytes());
        base.extend_from_slice(&relay_tag.to_be_bytes());
        base.extend_from_slice(&timestamp.to_be_bytes());
        base.push(2);
        base.push(body.len() as u8);
        base.extend_from_slice(&body);
        let mut message = b"RelayRequestData".to_vec();
        message.extend_from_slice(bob.as_bytes());
        message.extend_from_slice(charlie.as_bytes());
        message.extend_from_slice(&base);
        let signature = self.engine.sign(&message);
        let block = blocks::relay_request(nonce, relay_tag, timestamp, 2, endpoint, &signature)?;
        let runtime = self.ssu2.as_mut().ok_or(LiveError::NotConfigured)?;
        if runtime.relay_sessions.len() >= MAX_RELAY_STATE {
            return Err(LiveError::Capacity);
        }
        runtime.relay_sessions.insert(
            nonce,
            RelayClientSession {
                bob: *bob,
                charlie: *charlie,
                started: Instant::now(),
                hole_punch: false,
            },
        );
        if let Err(error) = send_control_to(runtime, bob, block, mono) {
            runtime.relay_sessions.remove(&nonce);
            return Err(error);
        }
        Ok(nonce)
    }

    pub fn connect_ssu2(
        &mut self,
        remote_record: Vec<u8>,
        target: SocketAddr,
    ) -> Result<RouterHash, LiveError> {
        self.connect_ssu2_with_token(remote_record, target, [0; 8])
    }

    fn connect_ssu2_with_token(
        &mut self,
        remote_record: Vec<u8>,
        target: SocketAddr,
        token: [u8; 8],
    ) -> Result<RouterHash, LiveError> {
        if self.ssu2.is_none() || !self.online {
            return Err(LiveError::NotConfigured);
        }
        if self
            .ssu2
            .as_ref()
            .is_some_and(|runtime| runtime.proxy_ready() == Some(false))
        {
            return Err(LiveError::NotConfigured);
        }
        let wall = self.wall()?;
        let mono = self.mono()?;
        let info = RouterInfo::parse(&remote_record)?;
        info.verify_envelope(
            self.network(),
            wall,
            Duration::from_secs(90 * 60),
            Duration::from_secs(120),
        )?;
        let remote_id = RouterHash::from_bytes(*info.identity().ident_hash().as_bytes());
        let family = self.family_certs.verify_router(&info)?;
        if !self.is_trusted_peer(&remote_id, family.as_deref()) {
            return Err(LiveError::Untrusted);
        }
        if self.ssu2_handle(&remote_id).is_some() {
            return Err(LiveError::Capacity);
        }
        let handle = self.engine.reserve_session(remote_id, Mode::Ssu2, mono)?;
        let (initiator, request) = Initiator::start_with_reserved_policy_and_version(
            self.engine.encryption_key(),
            &self.local_record,
            &remote_record,
            self.network(),
            wall,
            token,
            0,
            self.config.ssu2_version,
            self.config.reservedrange,
        )?;
        let send_result = {
            let runtime = self.ssu2.as_mut().ok_or(LiveError::NotConfigured)?;
            runtime.send_packet(&request, target)
        };
        if let Err(error) = send_result {
            let _ = self.engine.disconnect_session(handle, mono);
            return Err(error);
        }
        let runtime = self.ssu2.as_mut().ok_or(LiveError::NotConfigured)?;
        runtime.peers.insert(
            target,
            Ssu2Peer {
                state: Ssu2PeerState::InitiatorWaitReply {
                    initiator,
                    handle,
                    remote_id,
                },
                last: Instant::now(),
            },
        );
        self.remember_family_member(remote_id, family);
        Ok(remote_id)
    }

    pub(super) fn ssu2_send_transport(
        &mut self,
        peer: RouterHash,
        bytes: &[u8],
        _expires: Timestamp,
    ) -> Result<(), LiveError> {
        let mono = self.mono()?;
        let runtime = self.ssu2.as_mut().ok_or(LiveError::NotConfigured)?;
        let addr = *runtime.by_peer.get(&peer).ok_or(LiveError::NotConnected)?;
        let message = Message::parse(Format::Transport, bytes)?;
        let limit = runtime.max_datagram.saturating_sub(128).clamp(12, MAX_BODY);
        let parts = fragments::fragment(&message, limit)?;
        let max_body = window_max_body(runtime.max_datagram);
        let packets = {
            let Some(entry) = runtime.peers.get_mut(&addr) else {
                return Err(LiveError::NotConnected);
            };
            let Ssu2PeerState::Data {
                window, receiver, ..
            } = &mut entry.state
            else {
                return Err(LiveError::NotConnected);
            };
            let ack = ack_block(receiver);
            let mut packets = Vec::new();
            for (index, part) in parts.into_iter().enumerate() {
                let mut body = part.to_vec();
                if index == 0
                    && let Some(ack) = &ack
                    && body.len() + ack.len() <= max_body
                {
                    body.extend_from_slice(ack);
                }
                let body = pad_minimum(body)?;
                packets.push(window.send(&body, mono)?);
            }
            packets
        };
        for packet in packets {
            runtime.send_packet(&packet, addr)?;
        }
        Ok(())
    }

    pub(super) fn ssu2_disconnect_all(&mut self) {
        let mono = self.mono().ok();
        let Some(runtime) = self.ssu2.as_mut() else {
            return;
        };
        let handles: Vec<Handle> = runtime
            .peers
            .values()
            .filter_map(|peer| match &peer.state {
                Ssu2PeerState::InitiatorWaitReply { handle, .. }
                | Ssu2PeerState::Data { handle, .. } => Some(*handle),
                Ssu2PeerState::ResponderWaitConfirmed { .. } => None,
            })
            .collect();
        runtime.peers.clear();
        runtime.by_peer.clear();
        runtime.tokens = TokenTable::new();
        runtime.relays = RelayTable::new();
        runtime.remote_relay_tags.clear();
        runtime.peer_tests = PeerTests::new();
        runtime.reachability = Reachability::new();
        runtime.pending_paths.clear();
        runtime.relay_pending.clear();
        runtime.relay_sessions.clear();
        runtime.peer_test_pending.clear();
        runtime.peer_test_relay.clear();
        runtime.charlie_peer_tests.clear();
        runtime.pending_connects.clear();
        runtime.last_relay_response = None;
        runtime.last_peer_test_result = None;
        if let Some(mono) = mono {
            for handle in handles {
                let _ = self.engine.disconnect_session(handle, mono);
            }
        }
    }

    pub(super) fn ssu2_readable(&mut self) -> Result<(), LiveError> {
        if !self.online {
            return Ok(());
        }
        let Some(mut runtime) = self.ssu2.take() else {
            return Ok(());
        };
        let result = (|| -> Result<(), LiveError> {
            loop {
                let mut buffer = [0u8; 2048];
                match runtime.socket.recv_from(&mut buffer) {
                    Ok((n, source)) => {
                        let (addr, header_len) = if let Some(proxy) = runtime.proxy.as_ref() {
                            let Some(relay) = proxy.relay else {
                                continue;
                            };
                            if source != relay {
                                continue;
                            }
                            match socks5_udp::decapsulate(&buffer[..n]) {
                                Ok((target, payload)) if !payload.is_empty() => {
                                    (target, n - payload.len())
                                }
                                _ => continue,
                            }
                        } else {
                            (source, 0)
                        };
                        let payload_len = n - header_len;
                        if payload_len <= runtime.max_datagram {
                            let _ = self.process_ssu2_datagram(
                                &mut runtime,
                                addr,
                                &buffer[header_len..n],
                            );
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        })();
        self.ssu2 = Some(runtime);
        if result.is_ok() {
            let connects = self
                .ssu2
                .as_mut()
                .map(|runtime| std::mem::take(&mut runtime.pending_connects))
                .unwrap_or_default();
            for (peer, target, token) in connects {
                let Ok(wall) = self.wall() else {
                    continue;
                };
                if self.ssu2_established_peers().contains(&peer) {
                    continue;
                }
                if let Ok(Some(record)) = self.engine.get_router(peer, wall) {
                    let _ = self.connect_ssu2_with_token(record, target, token);
                }
            }
        }
        result
    }

    pub(super) fn ssu2_proxy_event(
        &mut self,
        readable: bool,
        writable: bool,
    ) -> Result<(), LiveError> {
        let Some(mut runtime) = self.ssu2.take() else {
            return Ok(());
        };
        let lost = runtime.drive_proxy_io(readable, writable);
        self.ssu2 = Some(runtime);
        if lost {
            self.ssu2_disconnect_all();
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn queue_relay_connect(
        &mut self,
        runtime: &mut Ssu2Runtime,
        nonce: u32,
        code: u8,
        timestamp: u32,
        version: u8,
        endpoint: Option<SocketAddr>,
        signature: &[u8],
        token: Option<[u8; 8]>,
        wall: Timestamp,
    ) -> bool {
        let Some((bob, charlie)) = runtime
            .relay_sessions
            .get(&nonce)
            .map(|session| (session.bob, session.charlie))
        else {
            return false;
        };
        runtime.last_relay_response = Some((nonce, code, endpoint));
        if code != 0 {
            runtime.relay_sessions.remove(&nonce);
            return false;
        }
        let (Some(endpoint), Some(token)) = (endpoint, token) else {
            return false;
        };
        if runtime
            .pending_connects
            .iter()
            .any(|(peer, _, _)| *peer == charlie)
        {
            return false;
        }
        let data = relay_response_data(nonce, timestamp, version, Some(endpoint));
        let mut message = b"RelayAgreementOK".to_vec();
        message.extend_from_slice(bob.as_bytes());
        message.extend_from_slice(&data);
        let Ok(Some(record)) = self.engine.get_router(charlie, wall) else {
            return false;
        };
        if !verify_router_signature(&record, &message, signature) {
            return false;
        }
        if runtime.pending_connects.len() >= 16 {
            return false;
        }
        runtime.pending_connects.push((charlie, endpoint, token));
        true
    }

    fn maybe_send_peer_test_6(&mut self, runtime: &mut Ssu2Runtime, nonce: u32, wall: Timestamp) {
        let Some(pending) = runtime.peer_test_pending.remove(&nonce) else {
            return;
        };
        if pending.got5
            && let (Some(charlie), Some(signed), Some(endpoint)) = (
                pending.charlie,
                pending.msg5_signed.clone(),
                pending.charlie_endpoint,
            )
            && let Ok(Some(record)) = self.engine.get_router(charlie, wall)
            && let Some(intro) = router_intro_key(&record, wall, self.config.reservedrange)
        {
            let _ = send_peer_test_out_of_session(
                runtime,
                &intro,
                self.network(),
                endpoint,
                nonce,
                6,
                Some(endpoint),
                &signed,
                wall,
            );
        }
        runtime.peer_test_pending.insert(nonce, pending);
    }

    fn handle_ssu2_out_of_session(
        &mut self,
        runtime: &mut Ssu2Runtime,
        source: SocketAddr,
        packet: OutOfSessionPackets,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<(), LiveError> {
        if let Some(seconds) = packet.datetime
            && wall.seconds().abs_diff(u64::from(seconds)) > PEER_TEST_SKEW_SECONDS
        {
            return Ok(());
        }
        match packet.kind {
            out_of_session::HOLE_PUNCH => {
                runtime.hole_punch_count = runtime.hole_punch_count.saturating_add(1);
                if let Some(response) = packet.relay_response {
                    if let Some(session) = runtime.relay_sessions.get_mut(&response.nonce) {
                        session.hole_punch = true;
                    }
                    let _ = self.queue_relay_connect(
                        runtime,
                        response.nonce,
                        response.code,
                        response.timestamp,
                        response.version,
                        response.endpoint,
                        &response.signature,
                        response.token,
                        wall,
                    );
                }
            }
            out_of_session::PEER_TEST => {
                let Some(test) = packet.peer_test else {
                    return Ok(());
                };
                let Some(nonce) = peer_test_nonce(&test.signed_data) else {
                    return Ok(());
                };
                match test.message {
                    5 => {
                        if let Some(mut pending) = runtime.peer_test_pending.remove(&nonce) {
                            pending.got5 = true;
                            pending.msg5_signed = Some(test.signed_data);
                            pending.charlie_endpoint = Some(source);
                            runtime.peer_test_pending.insert(nonce, pending);
                            self.maybe_send_peer_test_6(runtime, nonce, wall);
                        }
                    }
                    6 => {
                        if let Some(state) = runtime.charlie_peer_tests.remove(&nonce) {
                            let _ = send_peer_test_out_of_session(
                                runtime,
                                &state.intro_key,
                                self.network(),
                                source,
                                nonce,
                                7,
                                Some(source),
                                &test.signed_data,
                                wall,
                            );
                        }
                    }
                    7 => {
                        if let Some(pending) = runtime.peer_test_pending.remove(&nonce)
                            && pending.got5
                            && runtime
                                .reachability
                                .record_test(source.is_ipv6(), true, mono)
                                .is_ok()
                        {
                            runtime.last_peer_test_result = Some((nonce, 0));
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn process_ssu2_datagram(
        &mut self,
        runtime: &mut Ssu2Runtime,
        addr: SocketAddr,
        packet: &[u8],
    ) -> Result<(), LiveError> {
        let wall = self.wall()?;
        let mono = self.mono()?;
        if let Some(peer) = runtime.peers.remove(&addr) {
            let (next, result) = match peer.state {
                Ssu2PeerState::InitiatorWaitReply {
                    mut initiator,
                    handle,
                    remote_id,
                } => match initiator.open_reply(packet, wall)? {
                    InitiatorReply::Retry(request) => {
                        runtime.send_packet(&request, addr)?;
                        (
                            Some(Ssu2PeerState::InitiatorWaitReply {
                                initiator,
                                handle,
                                remote_id,
                            }),
                            Ok(()),
                        )
                    }
                    InitiatorReply::Confirmed {
                        packet: confirmed,
                        established,
                    } => {
                        runtime.send_packet(&confirmed, addr)?;
                        let remote_datetime = established.remote_datetime;
                        let result = (|| -> Result<Ssu2PeerState, LiveError> {
                            self.engine.establish_session(handle, remote_id, mono)?;
                            let (sender, receiver) = established.data_phase();
                            let window =
                                Window::new(sender, window_max_body(runtime.max_datagram))?;
                            let reassembly =
                                Reassembly::new(64, 256 * 1024).map_err(|_| LiveError::Capacity)?;
                            runtime.by_peer.insert(remote_id, addr);
                            Ok(Ssu2PeerState::Data {
                                window,
                                receiver,
                                reassembly,
                                peer: remote_id,
                                handle,
                            })
                        })();
                        if result.is_ok() {
                            self.record_peer_time(remote_id, remote_datetime, wall, mono);
                        }
                        match result {
                            Ok(state) => (Some(state), Ok(())),
                            Err(error) => (None, Err(error)),
                        }
                    }
                },
                Ssu2PeerState::ResponderWaitConfirmed { responder } => {
                    match responder.finish(packet, wall) {
                        Ok(established) => {
                            let remote_id = established.remote_id();
                            let remote_datetime = established.remote_datetime;
                            let result = (|| -> Result<Ssu2PeerState, LiveError> {
                                if !self.is_trusted_router(&remote_id) {
                                    return Err(LiveError::Untrusted);
                                }
                                let handle =
                                    self.engine.reserve_session(remote_id, Mode::Ssu2, mono)?;
                                self.engine.establish_session(handle, remote_id, mono)?;
                                let (sender, receiver) = established.data_phase();
                                let window =
                                    Window::new(sender, window_max_body(runtime.max_datagram))?;
                                let reassembly = Reassembly::new(64, 256 * 1024)
                                    .map_err(|_| LiveError::Capacity)?;
                                runtime.by_peer.insert(remote_id, addr);
                                Ok(Ssu2PeerState::Data {
                                    window,
                                    receiver,
                                    reassembly,
                                    peer: remote_id,
                                    handle,
                                })
                            })();
                            if result.is_ok() {
                                self.record_peer_time(remote_id, remote_datetime, wall, mono);
                            }
                            match result {
                                Ok(state) => (Some(state), Ok(())),
                                Err(error) => (None, Err(error)),
                            }
                        }
                        Err(error) => (None, Err(error.into())),
                    }
                }
                Ssu2PeerState::Data {
                    mut window,
                    mut receiver,
                    mut reassembly,
                    peer,
                    handle,
                } => {
                    let mut keep = true;
                    let observed_ip = addr.ip();
                    let result = (|| -> Result<(), LiveError> {
                        let opened = receiver.open(packet)?;
                        let decoded = blocks::decode(&opened.body).map_err(|_| {
                            LiveError::Ssu2(ghosts_i2p_transport::ssu2::packet::Error::Block)
                        })?;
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
                                Block::RouterInfo(info) => {
                                    let _ = self.admit_router_record_observed(
                                        addr.ip(),
                                        &info.record,
                                        wall,
                                    );
                                }
                                Block::RelayTagRequest => {
                                    if self.config.share > 0
                                        && let Ok(tag) = runtime.relays.reserve(peer, addr, mono)
                                    {
                                        controller.push(blocks::relay_tag(tag));
                                    }
                                }
                                Block::RelayTag(tag) => {
                                    runtime.remote_relay_tags.insert(peer, tag);
                                }
                                Block::RelayRequest(request) => {
                                    if let Ok(frame) = blocks::relay_request(
                                        request.nonce,
                                        request.relay_tag,
                                        request.timestamp,
                                        request.version,
                                        request.endpoint,
                                        request.signature,
                                    ) {
                                        let body = &frame[3..];
                                        let now_seconds =
                                            u32::try_from(wall.seconds()).unwrap_or(u32::MAX);
                                        match runtime.relays.resolve(request.relay_tag, mono) {
                                            Some((charlie, _))
                                                if runtime.by_peer.contains_key(&charlie)
                                                    && runtime.relay_pending.len()
                                                        < MAX_RELAY_STATE
                                                    && !runtime
                                                        .relay_pending
                                                        .contains_key(&request.nonce) =>
                                            {
                                                runtime.relay_pending.insert(
                                                    request.nonce,
                                                    RelayPending {
                                                        alice: peer,
                                                        started: Instant::now(),
                                                    },
                                                );
                                                let mut payload = Vec::new();
                                                append_router_info(
                                                    runtime,
                                                    &mut self.engine,
                                                    &peer,
                                                    wall,
                                                    &mut payload,
                                                );
                                                if let Ok(intro) =
                                                    blocks::relay_intro(peer.as_bytes(), &body[1..])
                                                {
                                                    payload.extend_from_slice(&intro);
                                                }
                                                if payload.len() < 8
                                                    || send_control_to(
                                                        runtime, &charlie, payload, mono,
                                                    )
                                                    .is_err()
                                                {
                                                    runtime.relay_pending.remove(&request.nonce);
                                                }
                                            }
                                            _ => {
                                                let data = relay_response_data(
                                                    request.nonce,
                                                    now_seconds,
                                                    2,
                                                    None,
                                                );
                                                let mut message = b"RelayAgreementOK".to_vec();
                                                message
                                                    .extend_from_slice(self.identity().as_bytes());
                                                message.extend_from_slice(&data);
                                                let signature = self.engine.sign(&message);
                                                if let Ok(block) = blocks::relay_response(
                                                    5,
                                                    request.nonce,
                                                    now_seconds,
                                                    None,
                                                    &signature,
                                                    None,
                                                ) {
                                                    controller.push(block);
                                                }
                                            }
                                        }
                                    }
                                }
                                Block::RelayIntro(intro) => {
                                    let alice_hash = RouterHash::from_bytes(intro.alice_hash);
                                    let mut request_body =
                                        Vec::with_capacity(1 + intro.intro.len());
                                    request_body.push(0);
                                    request_body.extend_from_slice(intro.intro);
                                    if let Ok(request) = blocks::parse_relay_request(&request_body)
                                    {
                                        let now_seconds =
                                            u32::try_from(wall.seconds()).unwrap_or(u32::MAX);
                                        let nonce = request.nonce;
                                        let mut code = 0u8;
                                        let mut effective_endpoint = None;
                                        let record =
                                            self.engine.get_router(alice_hash, wall).ok().flatten();
                                        if let Some(record) = record.as_deref() {
                                            let end =
                                                15usize.saturating_add(request_body[14] as usize);
                                            if request_body.len() < end {
                                                code = 70;
                                            } else {
                                                let mut message = b"RelayRequestData".to_vec();
                                                message.extend_from_slice(peer.as_bytes());
                                                message
                                                    .extend_from_slice(self.identity().as_bytes());
                                                message.extend_from_slice(&request_body[1..end]);
                                                if !verify_router_signature(
                                                    record,
                                                    &message,
                                                    request.signature,
                                                ) {
                                                    code = 67;
                                                } else if request.endpoint.port() == 0
                                                    || request.endpoint.ip().is_unspecified()
                                                {
                                                    code = 70;
                                                } else {
                                                    effective_endpoint = Some(request.endpoint);
                                                }
                                            }
                                        } else {
                                            code = 70;
                                        }
                                        let local_info = local_ssu2_info(
                                            &self.local_record,
                                            wall,
                                            runtime.listen_addr,
                                            self.config.reservedrange,
                                        );
                                        let mut sent_accept = false;
                                        if code == 0
                                            && let Some(endpoint) = effective_endpoint
                                            && let Ok((local_intro, local_endpoint)) = local_info
                                            && let Ok(token) =
                                                runtime.tokens.token_for(endpoint, mono)
                                        {
                                            let data = relay_response_data(
                                                nonce,
                                                now_seconds,
                                                2,
                                                Some(local_endpoint),
                                            );
                                            let mut message = b"RelayAgreementOK".to_vec();
                                            message.extend_from_slice(peer.as_bytes());
                                            message.extend_from_slice(&data);
                                            let signature = self.engine.sign(&message);
                                            if let Ok(block) = blocks::relay_response(
                                                0,
                                                nonce,
                                                now_seconds,
                                                Some(local_endpoint),
                                                &signature,
                                                Some(token),
                                            ) {
                                                let response_for_udp = block.clone();
                                                controller.push(block);
                                                sent_accept = true;
                                                if let Some(record) = record.as_deref()
                                                    && let Some(alice_intro) = router_intro_key(
                                                        record,
                                                        wall,
                                                        self.config.reservedrange,
                                                    )
                                                {
                                                    let _ = send_hole_punch_out_of_session(
                                                        runtime,
                                                        &alice_intro,
                                                        self.network(),
                                                        endpoint,
                                                        nonce,
                                                        endpoint,
                                                        &response_for_udp,
                                                        wall,
                                                    );
                                                }
                                                let _ = local_intro;
                                            }
                                        }
                                        if !sent_accept {
                                            let code = if code == 0 { 65 } else { code };
                                            let data =
                                                relay_response_data(nonce, now_seconds, 2, None);
                                            let mut message = b"RelayAgreementOK".to_vec();
                                            message.extend_from_slice(peer.as_bytes());
                                            message.extend_from_slice(&data);
                                            let signature = self.engine.sign(&message);
                                            if let Ok(block) = blocks::relay_response(
                                                code,
                                                nonce,
                                                now_seconds,
                                                None,
                                                &signature,
                                                None,
                                            ) {
                                                controller.push(block);
                                            }
                                        }
                                    }
                                }
                                Block::RelayResponse(response) => {
                                    if let Some(pending) =
                                        runtime.relay_pending.remove(&response.nonce)
                                    {
                                        if let Ok(frame) = blocks::relay_response(
                                            response.code,
                                            response.nonce,
                                            response.timestamp,
                                            response.endpoint,
                                            response.signature,
                                            response.token,
                                        ) {
                                            let _ = send_control_to(
                                                runtime,
                                                &pending.alice,
                                                frame,
                                                mono,
                                            );
                                        }
                                    } else {
                                        let _ = self.queue_relay_connect(
                                            runtime,
                                            response.nonce,
                                            response.code,
                                            response.timestamp,
                                            response.version,
                                            response.endpoint,
                                            response.signature,
                                            response.token,
                                            wall,
                                        );
                                    }
                                }
                                Block::PeerTest(test) => {
                                    let now_seconds =
                                        u32::try_from(wall.seconds()).unwrap_or(u32::MAX);
                                    match test.message {
                                        1 => {
                                            if let Some(nonce) = peer_test_nonce(test.signed_data) {
                                                let candidates: Vec<RouterHash> = runtime
                                                    .by_peer
                                                    .keys()
                                                    .copied()
                                                    .filter(|peer_id| {
                                                        peer_id != &peer
                                                            && peer_id != &self.identity()
                                                    })
                                                    .collect();
                                                let mut charlie = None;
                                                for candidate in candidates {
                                                    if let Ok(Some(record)) =
                                                        self.engine.get_router(candidate, wall)
                                                        && router_peer_test_supported(
                                                            &record,
                                                            wall,
                                                            None,
                                                            self.config.reservedrange,
                                                        )
                                                    {
                                                        charlie = Some(candidate);
                                                        break;
                                                    }
                                                }
                                                if let Some(charlie) = charlie {
                                                    if runtime.peer_test_relay.len()
                                                        < MAX_PEER_TEST_STATE
                                                        && !runtime
                                                            .peer_test_relay
                                                            .contains_key(&nonce)
                                                    {
                                                        runtime.peer_test_relay.insert(
                                                            nonce,
                                                            PeerTestRelay {
                                                                alice: peer,
                                                                started: Instant::now(),
                                                            },
                                                        );
                                                        let mut payload = Vec::new();
                                                        append_router_info(
                                                            runtime,
                                                            &mut self.engine,
                                                            &peer,
                                                            wall,
                                                            &mut payload,
                                                        );
                                                        if let Ok(block) = blocks::peer_test(
                                                            2,
                                                            0,
                                                            Some(peer.as_bytes()),
                                                            test.signed_data,
                                                        ) {
                                                            payload.extend_from_slice(&block);
                                                        }
                                                        if payload.len() < 8
                                                            || send_control_to(
                                                                runtime, &charlie, payload, mono,
                                                            )
                                                            .is_err()
                                                        {
                                                            runtime.peer_test_relay.remove(&nonce);
                                                        }
                                                    }
                                                } else {
                                                    let zero = [0u8; 32];
                                                    if let Ok(block) = blocks::peer_test(
                                                        4,
                                                        2,
                                                        Some(&zero),
                                                        test.signed_data,
                                                    ) {
                                                        controller.push(block);
                                                    }
                                                }
                                            }
                                        }
                                        2 => {
                                            let base_len = peer_test_base_len(test.signed_data);
                                            let nonce = peer_test_nonce(test.signed_data);
                                            if let (Some(base_len), Some(nonce), Some(alice_hash)) =
                                                (base_len, nonce, test.router_hash)
                                            {
                                                let alice = RouterHash::from_bytes(alice_hash);
                                                let endpoint = parse_endpoint_slice(
                                                    &test.signed_data[10..base_len],
                                                );
                                                let record = self
                                                    .engine
                                                    .get_router(alice, wall)
                                                    .ok()
                                                    .flatten();
                                                let mut code = 0u8;
                                                let mut new_signed = Vec::new();
                                                if let Some(record) = record.as_deref() {
                                                    let mut message = b"PeerTestValidate".to_vec();
                                                    message.extend_from_slice(peer.as_bytes());
                                                    message.extend_from_slice(
                                                        &test.signed_data[..base_len],
                                                    );
                                                    if !verify_router_signature(
                                                        record,
                                                        &message,
                                                        &test.signed_data[base_len..],
                                                    ) {
                                                        code = 67;
                                                    } else if endpoint.is_none()
                                                        || endpoint.is_some_and(|ep| {
                                                            ep.port() == 0
                                                                || ep.ip().is_unspecified()
                                                        })
                                                    {
                                                        code = 70;
                                                    } else if !router_peer_test_supported(
                                                        record,
                                                        wall,
                                                        Some(
                                                            endpoint
                                                                .expect("checked endpoint")
                                                                .is_ipv6(),
                                                        ),
                                                        self.config.reservedrange,
                                                    ) {
                                                        code = 65;
                                                    } else if runtime.by_peer.contains_key(&alice) {
                                                        code = 68;
                                                    } else {
                                                        new_signed.extend_from_slice(
                                                            &test.signed_data[..base_len],
                                                        );
                                                        let mut message =
                                                            b"PeerTestValidate".to_vec();
                                                        message.extend_from_slice(peer.as_bytes());
                                                        message.extend_from_slice(alice.as_bytes());
                                                        message.extend_from_slice(&new_signed);
                                                        new_signed.extend_from_slice(
                                                            &self.engine.sign(&message),
                                                        );
                                                        if let Ok(block) = blocks::peer_test(
                                                            3,
                                                            0,
                                                            None,
                                                            &new_signed,
                                                        ) {
                                                            controller.push(block);
                                                        }
                                                        let endpoint = endpoint.unwrap();
                                                        if let Some(alice_intro) = router_intro_key(
                                                            record,
                                                            wall,
                                                            self.config.reservedrange,
                                                        ) && runtime.charlie_peer_tests.len()
                                                            < MAX_PEER_TEST_STATE
                                                        {
                                                            let _ = send_peer_test_out_of_session(
                                                                runtime,
                                                                &alice_intro,
                                                                self.network(),
                                                                endpoint,
                                                                nonce,
                                                                5,
                                                                None,
                                                                &new_signed,
                                                                wall,
                                                            );
                                                            runtime.charlie_peer_tests.insert(
                                                                nonce,
                                                                CharliePeerTest {
                                                                    intro_key: alice_intro,
                                                                    started: Instant::now(),
                                                                },
                                                            );
                                                        }
                                                    }
                                                } else {
                                                    code = 70;
                                                }
                                                if code != 0 {
                                                    if new_signed.is_empty() {
                                                        new_signed.extend_from_slice(
                                                            &test.signed_data[..base_len],
                                                        );
                                                        let mut message =
                                                            b"PeerTestValidate".to_vec();
                                                        message.extend_from_slice(peer.as_bytes());
                                                        message.extend_from_slice(alice.as_bytes());
                                                        message.extend_from_slice(&new_signed);
                                                        new_signed.extend_from_slice(
                                                            &self.engine.sign(&message),
                                                        );
                                                    }
                                                    if let Ok(block) = blocks::peer_test(
                                                        3,
                                                        code,
                                                        None,
                                                        &new_signed,
                                                    ) {
                                                        controller.push(block);
                                                    }
                                                }
                                                let _ = now_seconds;
                                            }
                                        }
                                        3 => {
                                            if let Some(nonce) = peer_test_nonce(test.signed_data)
                                                && let Some(pending) =
                                                    runtime.peer_test_relay.remove(&nonce)
                                            {
                                                let mut payload = Vec::new();
                                                append_router_info(
                                                    runtime,
                                                    &mut self.engine,
                                                    &peer,
                                                    wall,
                                                    &mut payload,
                                                );
                                                if let Ok(block) = blocks::peer_test(
                                                    4,
                                                    test.code,
                                                    Some(peer.as_bytes()),
                                                    test.signed_data,
                                                ) {
                                                    payload.extend_from_slice(&block);
                                                }
                                                if payload.len() >= 8 {
                                                    let _ = send_control_to(
                                                        runtime,
                                                        &pending.alice,
                                                        payload,
                                                        mono,
                                                    );
                                                }
                                            }
                                        }
                                        4 => {
                                            if test.code != 0
                                                && let Some(nonce) =
                                                    peer_test_nonce(test.signed_data)
                                            {
                                                runtime.last_peer_test_result =
                                                    Some((nonce, test.code));
                                            }
                                            if let Some(nonce) = peer_test_nonce(test.signed_data)
                                                && let Some(mut pending) =
                                                    runtime.peer_test_pending.remove(&nonce)
                                                && test.code == 0
                                                && let Some(charlie_hash) = test.router_hash
                                                && let Some(base_len) =
                                                    peer_test_base_len(test.signed_data)
                                                && parse_endpoint_slice(
                                                    &test.signed_data[10..base_len],
                                                )
                                                .is_some()
                                                && let Ok(Some(record)) = self.engine.get_router(
                                                    RouterHash::from_bytes(charlie_hash),
                                                    wall,
                                                )
                                            {
                                                let charlie = RouterHash::from_bytes(charlie_hash);
                                                let mut message = b"PeerTestValidate".to_vec();
                                                message.extend_from_slice(pending.bob.as_bytes());
                                                message
                                                    .extend_from_slice(self.identity().as_bytes());
                                                message.extend_from_slice(
                                                    &test.signed_data[..base_len],
                                                );
                                                if verify_router_signature(
                                                    &record,
                                                    &message,
                                                    &test.signed_data[base_len..],
                                                ) {
                                                    pending.charlie = Some(charlie);
                                                    runtime
                                                        .peer_test_pending
                                                        .insert(nonce, pending);
                                                    self.maybe_send_peer_test_6(
                                                        runtime, nonce, wall,
                                                    );
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                                Block::PathChallenge(value) => {
                                    controller.push(blocks::path_response(value));
                                }
                                Block::PathResponse(value) => {
                                    let nonce = u32::from_be_bytes(
                                        value[..4].try_into().expect("path nonce"),
                                    );
                                    if runtime.pending_paths.get(&nonce) == Some(&value) {
                                        runtime.pending_paths.remove(&nonce);
                                        if runtime
                                            .peer_tests
                                            .answer(nonce, peer, addr, 1, mono)
                                            .is_ok()
                                        {
                                            let _ = runtime.reachability.record_test(
                                                addr.is_ipv6(),
                                                true,
                                                mono,
                                            );
                                        }
                                    }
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
                                self.process_transport_message(peer, observed_ip, &body, wall)?;
                            } else if let Some(complete) = reassembly
                                .push(kind, &body, mono, wall)
                                .map_err(|_| LiveError::Capacity)?
                            {
                                self.process_transport_message(peer, observed_ip, &complete, wall)?;
                            }
                        }
                        if keep
                            && had_payload
                            && let Some(ack) = ack_block(&receiver)
                        {
                            let body = pad_minimum(ack)?;
                            let response = window.send_control(&body, mono)?;
                            runtime.send_packet(&response, addr)?;
                        }
                        for block in controller {
                            let body = pad_minimum(block)?;
                            let response = window.send_control(&body, mono)?;
                            runtime.send_packet(&response, addr)?;
                        }
                        Ok(())
                    })();
                    let next = if result.is_ok() && keep {
                        Some(Ssu2PeerState::Data {
                            window,
                            receiver,
                            reassembly,
                            peer,
                            handle,
                        })
                    } else {
                        let _ = self.engine.disconnect_session(handle, mono);
                        let _ = peer;
                        None
                    };
                    (next, result)
                }
            };
            if let Some(state) = next {
                runtime.peers.insert(
                    addr,
                    Ssu2Peer {
                        state,
                        last: Instant::now(),
                    },
                );
            } else if let Some(old) = runtime
                .by_peer
                .iter()
                .find_map(|(id, a)| (*a == addr).then_some(*id))
            {
                runtime.by_peer.remove(&old);
                runtime.remote_relay_tags.remove(&old);
            }
            return result;
        }
        if let Ok((local_intro, _)) = local_ssu2_info(
            &self.local_record,
            wall,
            runtime.listen_addr,
            self.config.reservedrange,
        ) && let Ok(packet) = out_of_session::decode(packet, &local_intro, self.network())
        {
            self.handle_ssu2_out_of_session(runtime, addr, packet, wall, mono)?;
            return Ok(());
        }
        let token = runtime
            .tokens
            .token_for(addr, mono)
            .map_err(|_| LiveError::Config)?;
        let mut options = ResponderOptions::new(token);
        options.check_reserved = self.config.reservedrange;
        options = options.with_version(self.config.ssu2_version)?;
        match Responder::accept(
            self.engine.encryption_key(),
            &self.local_record,
            packet,
            self.network(),
            wall,
            &options,
        )? {
            ResponderReply::Retry(retry) => {
                runtime.send_packet(&retry, addr)?;
            }
            ResponderReply::Created(responder, created) => {
                let _ = runtime.tokens.accept(token, addr, mono);
                runtime.send_packet(&created, addr)?;
                runtime.peers.insert(
                    addr,
                    Ssu2Peer {
                        state: Ssu2PeerState::ResponderWaitConfirmed {
                            responder: *responder,
                        },
                        last: Instant::now(),
                    },
                );
            }
        }
        Ok(())
    }

    pub(super) fn ssu2_tick(&mut self) -> Result<(), LiveError> {
        if self.ssu2.is_none() {
            return Ok(());
        }
        let proxy_lost = {
            let Some(runtime) = self.ssu2.as_mut() else {
                return Ok(());
            };
            runtime.proxy_tick(&self.poll, Instant::now())?
        };
        if proxy_lost {
            self.ssu2_disconnect_all();
        }
        let mono = self.mono()?;
        let Some(mut runtime) = self.ssu2.take() else {
            return Ok(());
        };
        let now = Instant::now();
        let mut retries = Vec::new();
        let mut failed = Vec::new();
        for (&addr, peer) in &mut runtime.peers {
            if let Ssu2PeerState::Data { window, .. } = &mut peer.state {
                match window.retry(mono) {
                    Ok(Some(packet)) => retries.push((addr, packet)),
                    Ok(None) => {}
                    Err(_) => failed.push(addr),
                }
            }
        }
        for (addr, packet) in retries {
            let _ = runtime.send_packet(&packet, addr);
        }
        let stale: Vec<SocketAddr> = runtime
            .peers
            .iter()
            .filter_map(|(addr, peer)| {
                let handshake = !matches!(peer.state, Ssu2PeerState::Data { .. });
                (handshake && now.duration_since(peer.last) > Duration::from_secs(10))
                    .then_some(*addr)
            })
            .collect();
        failed.extend(stale);
        for addr in failed {
            if let Some(peer) = runtime.peers.remove(&addr) {
                if let Ssu2PeerState::Data { handle, .. } = peer.state {
                    let _ = self.engine.disconnect_session(handle, mono);
                }
                if let Some(old) = runtime
                    .by_peer
                    .iter()
                    .find_map(|(id, a)| (*a == addr).then_some(*id))
                {
                    runtime.by_peer.remove(&old);
                    runtime.remote_relay_tags.remove(&old);
                }
            }
        }
        runtime
            .relay_pending
            .retain(|_, pending| pending.started.elapsed() < Duration::from_secs(60));
        runtime
            .relay_sessions
            .retain(|_, session| session.started.elapsed() < Duration::from_secs(120));
        runtime
            .peer_test_pending
            .retain(|_, pending| pending.started.elapsed() < Duration::from_secs(120));
        runtime
            .peer_test_relay
            .retain(|_, pending| pending.started.elapsed() < Duration::from_secs(60));
        runtime
            .charlie_peer_tests
            .retain(|_, pending| pending.started.elapsed() < Duration::from_secs(60));
        self.ssu2 = Some(runtime);
        Ok(())
    }
}
