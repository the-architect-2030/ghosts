//! Live local client-service listeners: SOCKS4a/5, HTTP proxy and SAM v3
//! wired onto the encrypted destination streaming transport.
use super::*;
use ghosts_i2p_client::{
    address_book::decode_destination,
    bob::{BobSession, MAX_LINE as BOB_MAX_LINE},
    http_proxy::{self, parse_proxy_request_with_policy},
    i2cp::{
        CREATE_SESSION, DESTROY_SESSION, I2cpServer, I2cpSessionOptions, RECONFIGURE_SESSION,
        SEND_MESSAGE, SESSION_STATUS, STATUS_CREATED, STATUS_DESTROYED, STATUS_REFUSED,
        STATUS_UPDATED, encode_frame,
    },
    sam::{MAX_LINE as SAM_MAX_LINE, SamServer, SendKind, Style, parse_send as parse_sam_send},
    socks_proxy::{self, Request as SocksRequest},
    tcp_tunnel::{ForwardConfig, Target as TcpTunnelTarget},
    udp_tunnel::Listener as UdpListener,
};
use ghosts_i2p_core::{
    config::{AccessPolicy, TunnelSpec},
    encoding::{Limits, base64_decode},
    http::HttpLimits,
    wire::DestinationHash,
};
use ghosts_i2p_destination::datagram::{
    DataMessage, MAX_DATAGRAM_SIZE, PROTOCOL_DATAGRAM, PROTOCOL_DATAGRAM2, PROTOCOL_DATAGRAM3,
    PROTOCOL_RAW, decode_datagram1, decode_datagram2, decode_datagram3, encode_data_message,
    encode_datagram1, encode_datagram2, encode_datagram3,
};
use ghosts_i2p_protocol::identity::IdentityEx;
use std::time::Duration;

const MAX_CLIENT_CONNECTIONS: usize = 256;
const MAX_CLIENT_READ: usize = 128 * 1024;
const CLIENT_OPEN_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ServiceKind {
    Socks,
    Http,
    Sam,
    I2cp,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SocksStage {
    Greeting,
    Request5,
    Request4,
}

enum PendingProtocol {
    Socks5,
    Socks4,
    HttpConnect,
    HttpRequest(Vec<u8>),
    Sam,
    TcpForward,
    BobStream,
}

#[derive(Clone, Copy)]
enum I2pTarget {
    Destination(Hash32),
    Blinded(BlindedPublicKey),
}

struct PendingOpen {
    protocol: PendingProtocol,
    local_destination: Hash32,
    target: Hash32,
    blinded: Option<BlindedPublicKey>,
    stream_id: Option<u32>,
    lookup_started: bool,
    silent: bool,
    preload: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct SamSessionState {
    pub(super) destination: Hash32,
    pub(super) style: Style,
    pub(super) udp_forward: Option<SocketAddr>,
    pub(super) owner: usize,
    pub(super) master: Option<String>,
}

struct SamPendingSend {
    local_destination: Hash32,
    target: Hash32,
    style: Style,
    size: usize,
    payload: Vec<u8>,
}

enum ClientMode {
    Socks {
        stage: SocksStage,
        local_destination: Hash32,
    },
    Http {
        local_destination: Hash32,
    },
    Sam {
        server: SamServer,
        local_destination: Hash32,
        pending_send: Option<SamPendingSend>,
    },
    SamAccept {
        local_destination: Hash32,
        silent: bool,
    },
    Bob {
        session: Box<BobSession>,
    },
    BobInboundAddress {
        local_destination: Hash32,
    },
    I2cp {
        server: I2cpServer,
        sessions: BTreeMap<u16, Hash32>,
        next_incoming: u32,
    },
    Pending {
        open: PendingOpen,
        deadline: Instant,
    },
    Relay {
        stream_id: u32,
        local_destination: Hash32,
        remote: Hash32,
        client_eof: bool,
    },
    Outproxy,
    Closing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutproxyStage {
    Connecting,
    AwaitGreeting,
    AwaitConnect,
    Relay,
}

struct OutproxyState {
    stage: OutproxyStage,
    host: String,
    port: u16,
    socks5: bool,
    client_eof: bool,
}

pub(super) struct ClientConn {
    id: usize,
    stream: TcpStream,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
    write_offset: usize,
    mode: ClientMode,
    close_after_write: bool,
    last_activity: Instant,
    forward_conn: Option<(u16, u32)>,
    upstream: Option<TcpStream>,
    upstream_write_buf: Vec<u8>,
    upstream_write_offset: usize,
    upstream_read_buf: Vec<u8>,
    outproxy: Option<OutproxyState>,
}

impl ClientConn {
    fn new(id: usize, stream: TcpStream, mode: ClientMode) -> Self {
        Self {
            id,
            stream,
            read_buf: Vec::new(),
            write_buf: Vec::new(),
            write_offset: 0,
            mode,
            close_after_write: false,
            last_activity: Instant::now(),
            forward_conn: None,
            upstream: None,
            upstream_write_buf: Vec::new(),
            upstream_write_offset: 0,
            upstream_read_buf: Vec::new(),
            outproxy: None,
        }
    }
    fn queue(&mut self, bytes: &[u8]) -> Result<(), LiveError> {
        let pending = self.write_buf.len().saturating_sub(self.write_offset);
        if pending + bytes.len() > MAX_WRITE_BUFFER {
            return Err(LiveError::Oversized);
        }
        if self.write_offset > 0 && self.write_offset >= self.write_buf.len() / 2 {
            self.write_buf.drain(..self.write_offset);
            self.write_offset = 0;
        }
        self.write_buf.extend_from_slice(bytes);
        Ok(())
    }
    fn write_empty(&self) -> bool {
        self.write_offset >= self.write_buf.len()
    }
    fn flush(&mut self) -> Result<bool, LiveError> {
        while self.write_offset < self.write_buf.len() {
            match self.stream.write(&self.write_buf[self.write_offset..]) {
                Ok(0) => return Ok(false),
                Ok(n) => self.write_offset += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(true),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        self.write_buf.clear();
        self.write_offset = 0;
        Ok(true)
    }
    fn queue_upstream(&mut self, bytes: &[u8]) -> Result<(), LiveError> {
        let pending = self
            .upstream_write_buf
            .len()
            .saturating_sub(self.upstream_write_offset);
        if pending + bytes.len() > MAX_WRITE_BUFFER {
            return Err(LiveError::Oversized);
        }
        if self.upstream_write_offset > 0
            && self.upstream_write_offset >= self.upstream_write_buf.len() / 2
        {
            self.upstream_write_buf.drain(..self.upstream_write_offset);
            self.upstream_write_offset = 0;
        }
        self.upstream_write_buf.extend_from_slice(bytes);
        Ok(())
    }
    fn flush_upstream(&mut self) -> Result<bool, LiveError> {
        let Some(upstream) = self.upstream.as_mut() else {
            return Ok(false);
        };
        while self.upstream_write_offset < self.upstream_write_buf.len() {
            match upstream.write(&self.upstream_write_buf[self.upstream_write_offset..]) {
                Ok(0) => return Ok(false),
                Ok(n) => self.upstream_write_offset += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(true),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        self.upstream_write_buf.clear();
        self.upstream_write_offset = 0;
        Ok(true)
    }
}

fn valid_socks_outproxy_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.ends_with(".i2p")
    {
        return false;
    }
    host.parse::<IpAddr>().is_ok()
        || host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-')
}

fn socks5_upstream_connect_request(host: &str, port: u16) -> Option<Vec<u8>> {
    let mut out = vec![5, 1, 0];
    if let Ok(address) = host.parse::<std::net::Ipv4Addr>() {
        out.push(1);
        out.extend_from_slice(&address.octets());
    } else if let Ok(address) = host.parse::<std::net::Ipv6Addr>() {
        out.push(4);
        out.extend_from_slice(&address.octets());
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return None;
        }
        out.push(3);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Some(out)
}

fn socks5_reply_total(input: &[u8]) -> Result<Option<usize>, ()> {
    if input.len() < 4 {
        return Ok(None);
    }
    if input[0] != 5 {
        return Err(());
    }
    match input[3] {
        1 => Ok((input.len() >= 10).then_some(10)),
        4 => Ok((input.len() >= 22).then_some(22)),
        3 => {
            if input.len() < 5 {
                return Ok(None);
            }
            let len = usize::from(input[4]);
            if len == 0 {
                return Err(());
            }
            Ok((input.len() >= 7 + len).then_some(7 + len))
        }
        _ => Err(()),
    }
}

fn find_header_end(input: &[u8]) -> Option<usize> {
    input
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn socks5_consumed(input: &[u8]) -> Option<usize> {
    if input.len() < 4 {
        return None;
    }
    let address = match input[3] {
        1 => 4,
        3 => {
            let len = usize::from(*input.get(4)?);
            1 + len
        }
        4 => 16,
        _ => return None,
    };
    Some(6 + address)
}

fn socks4_consumed(input: &[u8]) -> Option<usize> {
    if input.len() < 9 {
        return None;
    }
    let user_end = input[8..].iter().position(|byte| *byte == 0)?;
    let after_user = 8 + user_end + 1;
    let ip = &input[4..8];
    if ip[..3] == [0, 0, 0] && ip[3] != 0 {
        let host_end = input
            .get(after_user..)?
            .iter()
            .position(|byte| *byte == 0)?;
        Some(after_user + host_end + 1)
    } else {
        Some(after_user)
    }
}

fn sam_param(tokens: &[&str], key: &str) -> Option<String> {
    tokens.iter().skip(2).find_map(|token| {
        let (name, value) = token.split_once('=')?;
        name.eq_ignore_ascii_case(key).then(|| value.to_owned())
    })
}

impl LiveNode {
    pub fn enable_socks_proxy(
        &mut self,
        listen: SocketAddr,
        local_destination: Hash32,
    ) -> Result<SocketAddr, LiveError> {
        self.socks_outproxy = if self.config.socksproxy_outproxy_enabled {
            let port = self.config.socksproxy_outproxy_port;
            let host = self.config.socksproxy_outproxy.as_str();
            Some(if let Ok(ip) = host.parse::<IpAddr>() {
                SocketAddr::new(ip, port)
            } else {
                (host, port)
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut addresses| addresses.next())
                    .ok_or(LiveError::Config)?
            })
        } else {
            None
        };
        self.enable_service(ServiceKind::Socks, listen, local_destination)
    }

    pub fn enable_http_proxy(
        &mut self,
        listen: SocketAddr,
        local_destination: Hash32,
    ) -> Result<SocketAddr, LiveError> {
        self.enable_service(ServiceKind::Http, listen, local_destination)
    }

    pub fn enable_sam(
        &mut self,
        listen: SocketAddr,
        local_destination: Hash32,
    ) -> Result<SocketAddr, LiveError> {
        self.enable_service(ServiceKind::Sam, listen, local_destination)
    }

    pub fn enable_i2cp(
        &mut self,
        listen: SocketAddr,
        local_destination: Hash32,
    ) -> Result<SocketAddr, LiveError> {
        self.enable_service(ServiceKind::I2cp, listen, local_destination)
    }

    pub fn enable_bob(&mut self, listen: SocketAddr) -> Result<SocketAddr, LiveError> {
        if self.bob_listener.is_some() {
            return Err(LiveError::Config);
        }
        let mut listener = TcpListener::bind(listen)?;
        let addr = listener.local_addr()?;
        self.poll.registry().register(
            &mut listener,
            super::TOKEN_BOB_LISTENER,
            Interest::READABLE,
        )?;
        self.bob_listener = Some(listener);
        Ok(addr)
    }

    pub fn bob_listener_addr(&self) -> Option<SocketAddr> {
        self.bob_listener
            .as_ref()
            .and_then(|listener| listener.local_addr().ok())
    }

    pub(super) fn accept_bob(&mut self) -> Result<(), LiveError> {
        let Some(listener) = self.bob_listener.take() else {
            return Ok(());
        };
        let result = (|| -> Result<(), LiveError> {
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if self.client_conns.len() >= MAX_CLIENT_CONNECTIONS {
                            drop(stream);
                            continue;
                        }
                        stream.set_nodelay(true)?;
                        let id = self.next_client_id;
                        self.next_client_id = self.next_client_id.wrapping_add(1);
                        if id == 0 || TOKEN_CLIENT_BASE + id >= TOKEN_CONTROL_BASE {
                            self.next_client_id = 1;
                            drop(stream);
                            continue;
                        }
                        let token = Token(TOKEN_CLIENT_BASE + id);
                        self.poll.registry().register(
                            &mut stream,
                            token,
                            Interest::READABLE | Interest::WRITABLE,
                        )?;
                        let mut conn = ClientConn::new(
                            id,
                            stream,
                            ClientMode::Bob {
                                session: Box::new(BobSession::new()),
                            },
                        );
                        for line in BobSession::banner() {
                            conn.queue(format!("{line}\n").as_bytes())?;
                        }
                        self.client_conns.insert(id, conn);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        })();
        self.bob_listener = Some(listener);
        result
    }

    pub(super) fn accept_bob_proxy(&mut self, id: u16) -> Result<(), LiveError> {
        let Some(mut service) = self.bob_proxy_listeners.remove(&id) else {
            return Ok(());
        };
        let result = (|| -> Result<(), LiveError> {
            loop {
                match service.listener.accept() {
                    Ok((mut stream, _)) => {
                        if self.client_conns.len() >= MAX_CLIENT_CONNECTIONS {
                            drop(stream);
                            continue;
                        }
                        stream.set_nodelay(true)?;
                        let local_destination =
                            self.note_destination_activity(service.local_destination);
                        service.local_destination = local_destination;
                        let client_id = self.next_client_id;
                        self.next_client_id = self.next_client_id.wrapping_add(1);
                        if client_id == 0 || TOKEN_CLIENT_BASE + client_id >= TOKEN_CONTROL_BASE {
                            self.next_client_id = 1;
                            drop(stream);
                            continue;
                        }
                        let token = Token(TOKEN_CLIENT_BASE + client_id);
                        self.poll.registry().register(
                            &mut stream,
                            token,
                            Interest::READABLE | Interest::WRITABLE,
                        )?;
                        let mode = match service.kind {
                            ServiceKind::Socks => ClientMode::Socks {
                                stage: SocksStage::Greeting,
                                local_destination,
                            },
                            ServiceKind::Http => ClientMode::Http { local_destination },
                            _ => continue,
                        };
                        self.client_conns
                            .insert(client_id, ClientConn::new(client_id, stream, mode));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        })();
        self.bob_proxy_listeners.insert(id, service);
        result
    }

    /// Load a bounded hosts file (`name=base64destination`) into the live
    /// destination address book. No OS DNS or automatic discovery is used.
    pub fn load_hosts_file(&mut self, path: &std::path::Path) -> Result<usize, LiveError> {
        if !self.config.addressbook_enabled {
            return Err(LiveError::Config);
        }
        let metadata = std::fs::metadata(path).map_err(|_| LiveError::Config)?;
        if metadata.len() > 1024 * 1024 {
            return Err(LiveError::Oversized);
        }
        let text = std::fs::read_to_string(path).map_err(|_| LiveError::Config)?;
        let added = self
            .address_book
            .load_text(&text, true)
            .map_err(|_| LiveError::Config)?;
        if self.config.persist_addressbook && self.save_address_book().is_err() {
            return Err(LiveError::Config);
        }
        Ok(added)
    }

    /// Bind the SAM v3 UDP datagram forwarding socket. Sessions that specify
    /// `HOST`/`PORT` use UDP instead of TCP control-socket datagram lines.
    pub fn enable_sam_udp(
        &mut self,
        listen: SocketAddr,
        local_destination: Hash32,
    ) -> Result<SocketAddr, LiveError> {
        if !self.local_destinations.contains_key(&local_destination) {
            return Err(LiveError::NotConfigured);
        }
        if self.sam_udp.is_some() {
            return Err(LiveError::Config);
        }
        let mut socket = mio::net::UdpSocket::bind(listen)?;
        let addr = socket.local_addr()?;
        self.poll
            .registry()
            .register(&mut socket, super::TOKEN_SAM_UDP, Interest::READABLE)?;
        self.sam_udp = Some(super::SamUdpListener {
            socket,
            local_destination,
        });
        Ok(addr)
    }

    pub(super) fn sam_udp_readable(&mut self) -> Result<(), LiveError> {
        let Some(udp) = self.sam_udp.take() else {
            return Ok(());
        };
        let result = (|| -> Result<(), LiveError> {
            loop {
                let mut buffer = [0u8; 32768];
                match udp.socket.recv_from(&mut buffer) {
                    Ok((n, _)) => {
                        let _ = self.handle_sam_udp_datagram(&buffer[..n]);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        })();
        self.sam_udp = Some(udp);
        result
    }

    fn handle_sam_udp_datagram(&mut self, packet: &[u8]) -> Result<(), LiveError> {
        let Some(pos) = packet.iter().position(|byte| *byte == b'\n') else {
            return Ok(());
        };
        let mut header = &packet[..pos];
        if header.last() == Some(&b'\r') {
            header = &header[..header.len() - 1];
        }
        if header.is_empty() || header.len() > SAM_MAX_LINE || !header.is_ascii() {
            return Ok(());
        }
        let payload = &packet[pos + 1..];
        if payload.len() > MAX_DATAGRAM_SIZE {
            return Ok(());
        }
        let header = std::str::from_utf8(header).map_err(|_| LiveError::Config)?;
        let tokens: Vec<&str> = header.split_whitespace().collect();
        if tokens.len() < 2 {
            return Ok(());
        }
        let session_id = tokens[0];
        let destination = tokens[1];
        let port_param = |key: &str| {
            tokens[2..].iter().find_map(|token| {
                let (name, value) = token.split_once('=')?;
                name.eq_ignore_ascii_case(key)
                    .then(|| value.parse::<u16>().ok())
                    .flatten()
            })
        };
        let from_port = port_param("FROM_PORT").unwrap_or(0);
        let to_port = port_param("TO_PORT").unwrap_or(0);
        let Some(session) = self.sam_sessions.get(session_id).cloned() else {
            return Ok(());
        };
        let (local_destination, style) = (session.destination, session.style);
        let target = if destination.contains(".i2p") {
            match self.resolve_i2p_target(destination) {
                Some(I2pTarget::Destination(hash)) => Some(hash),
                Some(I2pTarget::Blinded(blinded)) => self.blinded_destination_resolved(&blinded),
                None => None,
            }
        } else {
            self.resolve_endpoint_destination(destination)
        };
        let Some(target) = target else {
            return Ok(());
        };
        match style {
            Style::Datagram(_) | Style::Raw => {
                self.send_sam_datagram(
                    local_destination,
                    target,
                    style,
                    payload,
                    from_port,
                    to_port,
                )?;
            }
            Style::Stream | Style::Master => {}
        }
        Ok(())
    }

    pub(super) fn resolve_endpoint_destination(&self, endpoint: &str) -> Option<Hash32> {
        if endpoint.contains(".i2p") {
            if let Ok(Some(blinded)) = self.address_book.resolve_b33(endpoint) {
                return self.blinded_destination_resolved(&blinded);
            }
            return self
                .address_book
                .resolve(endpoint)
                .ok()
                .flatten()
                .map(|hash| Hash32::from_bytes(*hash.as_bytes()));
        }
        if let Ok(hash) = decode_destination(endpoint) {
            return Some(Hash32::from_bytes(*hash.as_bytes()));
        }
        let mut bytes = [0u8; 32];
        let written = base64_decode(
            endpoint.as_bytes(),
            &mut bytes,
            Limits {
                input: endpoint.len(),
                output: 32,
            },
        )
        .ok()?;
        (written == 32).then(|| Hash32::from_bytes(bytes))
    }

    /// Activate validated `clients.config`/tunnels sections on the live node.
    /// Each section gets an isolated destination tunnel pool and optional idle
    /// rebuild policy; server tunnels map accepted streams to the configured
    /// local TCP target, client tunnels bind the local address.
    pub fn apply_tunnel_specs(&mut self, specs: &[TunnelSpec]) -> Result<usize, LiveError> {
        let mut applied = 0usize;
        let single = specs.len() == 1;
        let mut first_destination: Option<Hash32> = None;
        for spec in specs {
            spec.destination_options
                .require_runtime_support()
                .map_err(|_| LiveError::Config)?;
            let local_destination = if spec.keys == "shareddest" {
                self.ensure_local_destination()?
            } else if !spec.keys.is_empty() && !spec.keys.starts_with("transient") {
                self.load_destination_key_file(std::path::Path::new(&spec.keys))?
            } else if single {
                if let Some(destination) = first_destination {
                    destination
                } else {
                    let destination = self.ensure_local_destination()?;
                    first_destination = Some(destination);
                    destination
                }
            } else {
                self.create_transient_local_destination()?
            };
            self.set_destination_policy(local_destination, spec.destination_options.clone())?;
            if !spec.server && spec.close_idle_ms > 0 {
                self.configure_destination_idle(
                    local_destination,
                    spec.close_idle_ms,
                    spec.new_destination_on_resume,
                )?;
            }
            if spec.server {
                let host = spec.endpoint.as_str();
                let ip = if host.eq_ignore_ascii_case("localhost") {
                    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                } else {
                    host.parse::<IpAddr>().map_err(|_| LiveError::Address)?
                };
                if spec.port == 0 || spec.inbound_port == 0 {
                    return Err(LiveError::Config);
                }
                let target = SocketAddr::new(ip, spec.port);
                let listen = SocketAddr::new(spec.address, spec.inbound_port);
                let allowed_peers = match &spec.access {
                    AccessPolicy::Unrestricted => None,
                    AccessPolicy::AllowList(peers) => Some(peers.clone()),
                };
                self.enable_tcp_server_forwarder_with_options(
                    &spec.name,
                    listen,
                    local_destination,
                    target,
                    16,
                    allowed_peers,
                )?;
            } else {
                let target = self
                    .resolve_endpoint_destination(&spec.endpoint)
                    .ok_or(LiveError::Address)?;
                let port = if spec.destination_port != 0 {
                    spec.destination_port
                } else {
                    return Err(LiveError::Config);
                };
                if spec.port == 0 {
                    return Err(LiveError::Config);
                }
                let listen = SocketAddr::new(spec.address, spec.port);
                self.enable_tcp_client_forwarder(
                    &spec.name,
                    listen,
                    local_destination,
                    target,
                    port,
                )?;
            }
            applied += 1;
        }
        Ok(applied)
    }

    /// Bind one UDP forwarder from the CLI (`LISTEN,DESTINATION,PORT`).
    pub fn enable_udp_forwarder_spec(
        &mut self,
        listen: SocketAddr,
        destination: &str,
        port: u16,
    ) -> Result<SocketAddr, LiveError> {
        let local_destination = self.ensure_local_destination()?;
        let target = self
            .resolve_endpoint_destination(destination)
            .ok_or(LiveError::Address)?;
        if port == 0 {
            return Err(LiveError::Config);
        }
        self.enable_udp_forwarder(listen, local_destination, target, port)
    }

    pub fn enable_tcp_client_forwarder(
        &mut self,
        name: &str,
        listen: SocketAddr,
        local_destination: Hash32,
        target: Hash32,
        target_port: u16,
    ) -> Result<SocketAddr, LiveError> {
        self.enable_tcp_client_forwarder_with_limit(
            name,
            listen,
            local_destination,
            target,
            target_port,
            16,
        )
    }

    /// Bind a TCP client forwarder with an explicit per-forward connection limit
    /// (`1..=64`). The caller supplies the local destination and remote target.
    pub fn enable_tcp_client_forwarder_with_limit(
        &mut self,
        name: &str,
        listen: SocketAddr,
        local_destination: Hash32,
        target: Hash32,
        target_port: u16,
        max_connections: usize,
    ) -> Result<SocketAddr, LiveError> {
        self.enable_tcp_client_forwarder_with_options(
            name,
            listen,
            local_destination,
            target,
            target_port,
            max_connections,
            None,
        )
    }

    /// Bind a TCP client forwarder with an explicit connection limit and optional
    /// destination allowlist (`None` or an empty list means unrestricted).
    pub fn enable_tcp_client_forwarder_with_options(
        &mut self,
        name: &str,
        listen: SocketAddr,
        local_destination: Hash32,
        target: Hash32,
        target_port: u16,
        max_connections: usize,
        allowed_peers: Option<Vec<DestinationHash>>,
    ) -> Result<SocketAddr, LiveError> {
        if !(1..=ghosts_i2p_client::tcp_tunnel::MAX_PER_FORWARD).contains(&max_connections) {
            return Err(LiveError::Config);
        }
        if !self.local_destinations.contains_key(&local_destination) {
            return Err(LiveError::NotConfigured);
        }
        let mut listener = TcpListener::bind(listen)?;
        let addr = listener.local_addr()?;
        let config = ForwardConfig {
            name: name.to_owned(),
            listen: addr,
            target: TcpTunnelTarget::Destination {
                hash: DestinationHash::from_bytes(*target.as_bytes()),
                port: target_port,
            },
            max_connections,
            allowed_peers: allowed_peers.filter(|peers| !peers.is_empty()),
        };
        let forward_id = self
            .tcp_forwarder
            .register(config)
            .map_err(|_| LiveError::Config)?;
        let token = Token(TOKEN_FORWARD_BASE + usize::from(forward_id));
        self.poll
            .registry()
            .register(&mut listener, token, Interest::READABLE)?;
        self.tcp_forwards.insert(
            forward_id,
            TcpForwardListener {
                listener: Some(listener),
                local_destination,
                target: TcpForwardTarget::Destination { hash: target },
            },
        );
        Ok(addr)
    }

    pub fn enable_tcp_server_forwarder(
        &mut self,
        name: &str,
        listen: SocketAddr,
        local_destination: Hash32,
        target: SocketAddr,
    ) -> Result<SocketAddr, LiveError> {
        self.enable_tcp_server_forwarder_with_limit(name, listen, local_destination, target, 16)
    }

    /// Bind a TCP server forwarder with an explicit per-forward connection limit
    /// (`1..=64`). The caller supplies the local destination and local target.
    pub fn enable_tcp_server_forwarder_with_limit(
        &mut self,
        name: &str,
        listen: SocketAddr,
        local_destination: Hash32,
        target: SocketAddr,
        max_connections: usize,
    ) -> Result<SocketAddr, LiveError> {
        self.enable_tcp_server_forwarder_with_options(
            name,
            listen,
            local_destination,
            target,
            max_connections,
            None,
        )
    }

    /// Bind a TCP server forwarder with an explicit connection limit and optional
    /// destination allowlist (`None` or an empty list means unrestricted).
    pub fn enable_tcp_server_forwarder_with_options(
        &mut self,
        name: &str,
        listen: SocketAddr,
        local_destination: Hash32,
        target: SocketAddr,
        max_connections: usize,
        allowed_peers: Option<Vec<DestinationHash>>,
    ) -> Result<SocketAddr, LiveError> {
        if !(1..=ghosts_i2p_client::tcp_tunnel::MAX_PER_FORWARD).contains(&max_connections) {
            return Err(LiveError::Config);
        }
        if !self.local_destinations.contains_key(&local_destination) {
            return Err(LiveError::NotConfigured);
        }
        let config = ForwardConfig {
            name: name.to_owned(),
            listen,
            target: TcpTunnelTarget::Local(target),
            max_connections,
            allowed_peers: allowed_peers.filter(|peers| !peers.is_empty()),
        };
        let forward_id = self
            .tcp_forwarder
            .register(config)
            .map_err(|_| LiveError::Config)?;
        self.tcp_forwards.insert(
            forward_id,
            TcpForwardListener {
                listener: None,
                local_destination,
                target: TcpForwardTarget::Local(target),
            },
        );
        Ok(listen)
    }

    pub fn enable_udp_forwarder(
        &mut self,
        listen: SocketAddr,
        local_destination: Hash32,
        target: Hash32,
        target_port: u16,
    ) -> Result<SocketAddr, LiveError> {
        self.enable_udp_forwarder_named("", listen, local_destination, target, target_port)
    }

    pub(super) fn enable_udp_forwarder_named(
        &mut self,
        name: &str,
        listen: SocketAddr,
        local_destination: Hash32,
        target: Hash32,
        target_port: u16,
    ) -> Result<SocketAddr, LiveError> {
        if !self.local_destinations.contains_key(&local_destination) {
            return Err(LiveError::NotConfigured);
        }
        let mut socket = mio::net::UdpSocket::bind(listen)?;
        let local_addr = socket.local_addr()?;
        let listener_id = self
            .udp_forwarder
            .add_listener(UdpListener {
                local: local_addr,
                target: DestinationHash::from_bytes(*target.as_bytes()),
                target_port,
            })
            .map_err(|_| LiveError::Config)?;
        let token = Token(TOKEN_UDP_BASE + usize::from(listener_id));
        self.poll
            .registry()
            .register(&mut socket, token, Interest::READABLE)?;
        let name = if name.is_empty() {
            format!("UDP forward {listener_id}")
        } else {
            name.to_owned()
        };
        self.udp_listeners.insert(
            listener_id,
            UdpForwardListener {
                socket,
                local_destination,
                local_addr,
                name,
                target,
                target_port,
            },
        );
        Ok(local_addr)
    }

    /// Sign and send a repliable datagram through the live destination
    /// encrypted session.
    pub fn send_destination_datagram(
        &mut self,
        local_destination: Hash32,
        target: Hash32,
        from_port: u16,
        to_port: u16,
        payload: &[u8],
    ) -> Result<(), LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        let encoded = {
            let local = self
                .local_destinations
                .get(&local_destination)
                .ok_or(LiveError::NotConfigured)?;
            let signed = encode_datagram1(&local.keys, payload)?;
            encode_data_message(from_port, to_port, PROTOCOL_DATAGRAM, &signed)?
        };
        let wall = self.wall()?;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let message = Message::new(Kind::Data, Self::random_message_id()?, expires, &encoded)?;
        if self.destination_session_ready(local_destination, target) {
            self.send_destination_message(local_destination, target, &message)
        } else {
            self.start_destination_message(local_destination, target, &message)
        }
    }

    pub(super) fn udp_readable(&mut self, listener_id: u16) -> Result<(), LiveError> {
        let Some(mut service) = self.udp_listeners.remove(&listener_id) else {
            return Ok(());
        };
        let result = (|| -> Result<(), LiveError> {
            loop {
                let mut buffer = [0u8; 32768];
                match service.socket.recv_from(&mut buffer) {
                    Ok((n, client)) => {
                        let mono = self.mono()?;
                        if let Ok(outgoing) =
                            self.udp_forwarder
                                .send(listener_id, client, &buffer[..n], mono)
                        {
                            service.local_destination =
                                self.note_destination_activity(service.local_destination);
                            let target = Hash32::from_bytes(*outgoing.destination.as_bytes());
                            self.send_destination_datagram(
                                service.local_destination,
                                target,
                                outgoing.from_port,
                                outgoing.to_port,
                                &outgoing.payload,
                            )?;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        })();
        self.udp_listeners.insert(listener_id, service);
        result
    }

    pub(super) fn handle_incoming_data_message(
        &mut self,
        local_destination: Hash32,
        remote: Hash32,
        message: &DataMessage,
    ) -> Result<bool, LiveError> {
        let mono = self.mono()?;
        let peer = DestinationHash::from_bytes(*remote.as_bytes());
        match message.protocol {
            PROTOCOL_DATAGRAM => {
                let Ok(signed) = decode_datagram1(&message.payload) else {
                    return Ok(false);
                };
                if signed.sender.as_bytes() != remote.as_bytes() {
                    return Ok(true);
                }
                let mut delivered = false;
                if let Ok(Some(incoming)) =
                    self.udp_forwarder
                        .receive(&peer, message.to_port, &signed.payload, mono)
                    && let Some(service) = self.udp_listeners.values().find(|service| {
                        service.local_addr.port() == message.to_port
                            && service.local_destination == local_destination
                    })
                {
                    let _ = service.socket.send_to(&incoming.payload, incoming.client);
                    delivered = true;
                }
                let sam = self.deliver_sam_datagram(
                    local_destination,
                    remote,
                    message.from_port,
                    message.to_port,
                    &signed.payload,
                    Style::Datagram(1),
                )?;
                Ok(delivered || sam)
            }
            PROTOCOL_DATAGRAM2 => {
                let Ok(signed) = decode_datagram2(&message.payload, &peer) else {
                    return Ok(false);
                };
                if signed.sender.as_bytes() != remote.as_bytes() {
                    return Ok(true);
                }
                self.deliver_sam_datagram(
                    local_destination,
                    remote,
                    message.from_port,
                    message.to_port,
                    &signed.payload,
                    Style::Datagram(2),
                )
            }
            PROTOCOL_DATAGRAM3 => {
                let Ok(signed) = decode_datagram3(&message.payload, &peer) else {
                    return Ok(false);
                };
                self.deliver_sam_datagram(
                    local_destination,
                    remote,
                    message.from_port,
                    message.to_port,
                    &signed.payload,
                    Style::Datagram(3),
                )
            }
            PROTOCOL_RAW => self.deliver_sam_datagram(
                local_destination,
                remote,
                message.from_port,
                message.to_port,
                &message.payload,
                Style::Raw,
            ),
            _ => Ok(false),
        }
    }

    fn deliver_sam_datagram(
        &mut self,
        local_destination: Hash32,
        remote: Hash32,
        from_port: u16,
        to_port: u16,
        payload: &[u8],
        style: Style,
    ) -> Result<bool, LiveError> {
        let mut torrent_delivered = false;
        if self
            .torrent_tunnels
            .iter()
            .any(|tunnel| tunnel.local_destination == local_destination)
        {
            if self.torrent_datagrams.len() < super::torrent::MAX_TORRENT_DATAGRAMS {
                self.torrent_datagrams
                    .push(super::torrent::TorrentDatagram {
                        local: local_destination,
                        remote,
                        from_port,
                        to_port,
                        payload: payload.to_vec(),
                        received: Instant::now(),
                    });
            }
            torrent_delivered = true;
        }
        let identity = self
            .remote_destinations
            .get(&remote)
            .map(|info| info.identity.clone())
            .unwrap_or_else(|| remote.as_bytes().to_vec());
        let destination_full = encode_b64(&identity)?;
        let destination_hash = encode_b64(remote.as_bytes())?;
        let header = match style {
            Style::Datagram(_) => format!(
                "DATAGRAM RECEIVED DESTINATION={} SIZE={} FROM_PORT={} TO_PORT={}\n",
                destination_full,
                payload.len(),
                from_port,
                to_port
            ),
            Style::Raw => format!("RAW RECEIVED SIZE={}\n", payload.len()),
            Style::Stream | Style::Master => return Ok(false),
        };
        let has_udp = self.sam_udp.is_some();
        let mut delivered = false;
        let mut udp_packets: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
        let mut line_owners: Vec<usize> = Vec::new();
        for session in self.sam_sessions.values() {
            let matches = session.destination == local_destination
                && match (style, session.style) {
                    (Style::Datagram(v), Style::Datagram(sv)) => v == sv,
                    (Style::Raw, Style::Raw) => true,
                    _ => false,
                };
            if !matches {
                continue;
            }
            if let Some(target) = session.udp_forward
                && has_udp
            {
                let packet = match style {
                    Style::Raw => payload.to_vec(),
                    Style::Datagram(version) => {
                        let destination = if version == 3 {
                            &destination_hash
                        } else {
                            &destination_full
                        };
                        let mut packet = destination.as_bytes().to_vec();
                        packet.push(b'\n');
                        packet.extend_from_slice(payload);
                        packet
                    }
                    _ => continue,
                };
                udp_packets.push((target, packet));
                delivered = true;
            } else {
                line_owners.push(session.owner);
            }
        }
        line_owners.sort_unstable();
        line_owners.dedup();
        for owner in line_owners {
            if let Some(conn) = self.client_conns.get_mut(&owner)
                && conn.queue(header.as_bytes()).is_ok()
                && conn.queue(payload).is_ok()
            {
                delivered = true;
            }
        }
        if let Some(udp) = self.sam_udp.as_ref() {
            for (target, packet) in udp_packets {
                let _ = udp.socket.send_to(&packet, target);
            }
        }
        Ok(delivered || torrent_delivered)
    }

    pub(super) fn send_sam_datagram(
        &mut self,
        local_destination: Hash32,
        target: Hash32,
        style: Style,
        payload: &[u8],
        from_port: u16,
        to_port: u16,
    ) -> Result<(), LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        let local_hash = DestinationHash::from_bytes(*local_destination.as_bytes());
        let target_hash = DestinationHash::from_bytes(*target.as_bytes());
        let (protocol, body) = {
            let local = self
                .local_destinations
                .get(&local_destination)
                .ok_or(LiveError::NotConfigured)?;
            match style {
                Style::Datagram(1) => (PROTOCOL_DATAGRAM, encode_datagram1(&local.keys, payload)?),
                Style::Datagram(2) => (
                    PROTOCOL_DATAGRAM2,
                    encode_datagram2(&local.keys, &target_hash, payload)?,
                ),
                Style::Datagram(3) => (PROTOCOL_DATAGRAM3, encode_datagram3(&local_hash, payload)?),
                Style::Raw => (PROTOCOL_RAW, payload.to_vec()),
                Style::Stream | Style::Master | Style::Datagram(_) => {
                    return Err(LiveError::Config);
                }
            }
        };
        let encoded = encode_data_message(from_port, to_port, protocol, &body)?;
        let wall = self.wall()?;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let message = Message::new(Kind::Data, Self::random_message_id()?, expires, &encoded)?;
        if self.destination_session_ready(local_destination, target) {
            self.send_destination_message(local_destination, target, &message)
        } else {
            self.start_destination_message(local_destination, target, &message)
        }
    }

    pub(super) fn deliver_i2cp_payload(
        &mut self,
        destination: Hash32,
        payload: &[u8],
    ) -> Result<bool, LiveError> {
        let mut delivered = false;
        for conn in self.client_conns.values_mut() {
            let mut frames = Vec::new();
            if let ClientMode::I2cp {
                server,
                sessions,
                next_incoming,
            } = &mut conn.mode
            {
                for (&sid, &local) in sessions.iter() {
                    if local != destination {
                        continue;
                    }
                    let id = *next_incoming;
                    if let Ok(frame) = server.incoming(sid, id, payload) {
                        let next = id.wrapping_add(1);
                        *next_incoming = if next == 0 { 1 } else { next };
                        frames.push(frame);
                    }
                }
            }
            for frame in frames {
                conn.queue(&frame)?;
                delivered = true;
            }
        }
        Ok(delivered)
    }

    fn cleanup_client(&mut self, conn: &ClientConn) {
        self.sam_sessions
            .retain(|_, session| session.owner != conn.id);
        if let Some((_, connection_id)) = conn.forward_conn {
            self.tcp_forwarder.close(connection_id);
        }
        if let ClientMode::Relay { stream_id, .. } = &conn.mode
            && self.stream_state(*stream_id) == Some(StreamState::Established)
        {
            let _ = self.stream_close(*stream_id);
        }
    }

    pub(super) fn accept_tcp_forward(&mut self, forward_id: u16) -> Result<(), LiveError> {
        let Some(mut service) = self.tcp_forwards.remove(&forward_id) else {
            return Ok(());
        };
        let result = (|| -> Result<(), LiveError> {
            let target = match service.target {
                TcpForwardTarget::Destination { hash, .. } => Some(hash),
                TcpForwardTarget::BobInbound => None,
                TcpForwardTarget::Local(_) | TcpForwardTarget::BobServer { .. } => return Ok(()),
            };
            let mut local_destination = service.local_destination;
            while let Some(listener) = service.listener.as_mut() {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if self.client_conns.len() >= MAX_CLIENT_CONNECTIONS {
                            drop(stream);
                            continue;
                        }
                        let mono = self.mono()?;
                        let Ok(forward_conn) = self.tcp_forwarder.open(forward_id, None, mono)
                        else {
                            drop(stream);
                            continue;
                        };
                        stream.set_nodelay(true)?;
                        local_destination = self.note_destination_activity(local_destination);
                        service.local_destination = local_destination;
                        let id = self.next_client_id;
                        self.next_client_id = self.next_client_id.wrapping_add(1);
                        if id == 0 || TOKEN_CLIENT_BASE + id >= TOKEN_CONTROL_BASE {
                            self.next_client_id = 1;
                            self.tcp_forwarder.close(forward_conn);
                            drop(stream);
                            continue;
                        }
                        let token = Token(TOKEN_CLIENT_BASE + id);
                        self.poll.registry().register(
                            &mut stream,
                            token,
                            Interest::READABLE | Interest::WRITABLE,
                        )?;
                        let mode = match service.target {
                            TcpForwardTarget::BobInbound => {
                                ClientMode::BobInboundAddress { local_destination }
                            }
                            TcpForwardTarget::Destination { .. } => ClientMode::Pending {
                                open: PendingOpen {
                                    protocol: PendingProtocol::TcpForward,
                                    local_destination,
                                    target: target.expect("destination forward target"),
                                    blinded: None,
                                    stream_id: None,
                                    lookup_started: false,
                                    silent: false,
                                    preload: Vec::new(),
                                },
                                deadline: Instant::now() + CLIENT_OPEN_TIMEOUT,
                            },
                            TcpForwardTarget::Local(_) | TcpForwardTarget::BobServer { .. } => {
                                self.tcp_forwarder.close(forward_conn);
                                drop(stream);
                                continue;
                            }
                        };
                        let mut conn = ClientConn::new(id, stream, mode);
                        conn.forward_conn = Some((forward_id, forward_conn));
                        self.client_conns.insert(id, conn);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        })();
        self.tcp_forwards.insert(forward_id, service);
        result
    }

    fn open_server_forward(
        &mut self,
        forward_id: u16,
        stream_id: u32,
        local_destination: Hash32,
        remote: Hash32,
        target: SocketAddr,
        preamble: Option<&[u8]>,
    ) -> Result<(), LiveError> {
        let mono = self.mono()?;
        let peer = DestinationHash::from_bytes(*remote.as_bytes());
        let forward_conn = self
            .tcp_forwarder
            .open(forward_id, Some(peer), mono)
            .map_err(|_| LiveError::Config)?;
        let mut std_stream = std::net::TcpStream::connect_timeout(&target, Duration::from_secs(2))?;
        if let Some(preamble) = preamble {
            std::io::Write::write_all(&mut std_stream, preamble)?;
        }
        std_stream.set_nonblocking(true)?;
        let mut stream = TcpStream::from_std(std_stream);
        if self.client_conns.len() >= MAX_CLIENT_CONNECTIONS {
            return Err(LiveError::Capacity);
        }
        let id = self.next_client_id;
        self.next_client_id = self.next_client_id.wrapping_add(1);
        if id == 0 || TOKEN_CLIENT_BASE + id >= TOKEN_CONTROL_BASE {
            self.next_client_id = 1;
            self.tcp_forwarder.close(forward_conn);
            return Err(LiveError::Capacity);
        }
        let token = Token(TOKEN_CLIENT_BASE + id);
        self.poll.registry().register(
            &mut stream,
            token,
            Interest::READABLE | Interest::WRITABLE,
        )?;
        let mode = ClientMode::Pending {
            open: PendingOpen {
                protocol: PendingProtocol::TcpForward,
                local_destination,
                target: remote,
                blinded: None,
                stream_id: Some(stream_id),
                lookup_started: true,
                silent: false,
                preload: Vec::new(),
            },
            deadline: Instant::now() + CLIENT_OPEN_TIMEOUT,
        };
        let mut conn = ClientConn::new(id, stream, mode);
        conn.forward_conn = Some((forward_id, forward_conn));
        self.client_conns.insert(id, conn);
        Ok(())
    }

    pub(super) fn rewrite_client_destination_references(&mut self, old: Hash32, new: Hash32) {
        let rewrite = |value: &mut Hash32| {
            if *value == old {
                *value = new;
            }
        };
        for session in self.sam_sessions.values_mut() {
            rewrite(&mut session.destination);
        }
        for destination in self.bob_destinations.values_mut() {
            rewrite(&mut destination.hash);
        }
        for conn in self.client_conns.values_mut() {
            match &mut conn.mode {
                ClientMode::Socks {
                    local_destination, ..
                }
                | ClientMode::Http { local_destination }
                | ClientMode::SamAccept {
                    local_destination, ..
                }
                | ClientMode::Relay {
                    local_destination, ..
                } => rewrite(local_destination),
                ClientMode::Sam {
                    local_destination, ..
                }
                | ClientMode::BobInboundAddress { local_destination } => {
                    rewrite(local_destination);
                }
                ClientMode::Bob { .. } => {}
                ClientMode::I2cp { sessions, .. } => {
                    for destination in sessions.values_mut() {
                        rewrite(destination);
                    }
                }
                ClientMode::Pending { open, .. } => rewrite(&mut open.local_destination),
                ClientMode::Outproxy | ClientMode::Closing => {}
            }
        }
    }

    pub(super) fn client_connection_uses_destination(&self, destination: Hash32) -> bool {
        let uses = |value: &Hash32| *value == destination;
        if self
            .sam_sessions
            .values()
            .any(|session| uses(&session.destination))
            || self
                .bob_destinations
                .values()
                .any(|destination| uses(&destination.hash))
        {
            return true;
        }
        self.client_conns.values().any(|conn| match &conn.mode {
            ClientMode::Socks {
                local_destination, ..
            }
            | ClientMode::Http { local_destination }
            | ClientMode::SamAccept {
                local_destination, ..
            }
            | ClientMode::Relay {
                local_destination, ..
            } => uses(local_destination),
            ClientMode::Sam {
                local_destination, ..
            }
            | ClientMode::BobInboundAddress { local_destination } => uses(local_destination),
            ClientMode::Bob { .. } => false,
            ClientMode::I2cp { sessions, .. } => sessions.values().any(uses),
            ClientMode::Pending { open, .. } => uses(&open.local_destination),
            ClientMode::Outproxy | ClientMode::Closing => false,
        })
    }

    fn make_i2cp_server(&self, inbound: u32, outbound: u32) -> I2cpServer {
        let mut server = I2cpServer::with_bandwidth_limits(inbound, outbound);
        server.set_address_book(self.address_book.clone());
        for local in self.local_destinations.values() {
            server.register_identity(local.keys.identity());
        }
        server
    }

    fn apply_i2cp_session_options(
        &mut self,
        destination: Hash32,
        options: &I2cpSessionOptions,
    ) -> bool {
        if options.destination_options_present
            && self
                .set_destination_policy(destination, options.destination.clone())
                .is_err()
        {
            return false;
        }
        if (options.close_idle_present || options.new_dest_present)
            && self
                .configure_destination_idle(
                    destination,
                    options.close_idle_ms,
                    options.new_dest_on_resume,
                )
                .is_err()
        {
            return false;
        }
        true
    }

    fn enable_service(
        &mut self,
        kind: ServiceKind,
        listen: SocketAddr,
        local_destination: Hash32,
    ) -> Result<SocketAddr, LiveError> {
        if !self.local_destinations.contains_key(&local_destination) {
            return Err(LiveError::NotConfigured);
        }
        match kind {
            ServiceKind::Socks if self.socks_listener.is_some() => return Err(LiveError::Config),
            ServiceKind::Http if self.http_listener.is_some() => return Err(LiveError::Config),
            ServiceKind::Sam if self.sam_listener.is_some() => return Err(LiveError::Config),
            ServiceKind::I2cp if self.i2cp_listener.is_some() => return Err(LiveError::Config),
            _ => {}
        }
        let mut listener = TcpListener::bind(listen)?;
        let addr = listener.local_addr()?;
        let token = match kind {
            ServiceKind::Socks => TOKEN_SOCKS_LISTENER,
            ServiceKind::Http => TOKEN_HTTP_LISTENER,
            ServiceKind::Sam => TOKEN_SAM_LISTENER,
            ServiceKind::I2cp => TOKEN_I2CP_LISTENER,
        };
        self.poll
            .registry()
            .register(&mut listener, token, Interest::READABLE)?;
        let service = ServiceListener {
            listener,
            local_destination,
        };
        match kind {
            ServiceKind::Socks => self.socks_listener = Some(service),
            ServiceKind::Http => self.http_listener = Some(service),
            ServiceKind::Sam => self.sam_listener = Some(service),
            ServiceKind::I2cp => self.i2cp_listener = Some(service),
        }
        Ok(addr)
    }

    pub(super) fn accept_service_client(&mut self, kind: ServiceKind) -> Result<(), LiveError> {
        let service = match kind {
            ServiceKind::Socks => self.socks_listener.take(),
            ServiceKind::Http => self.http_listener.take(),
            ServiceKind::Sam => self.sam_listener.take(),
            ServiceKind::I2cp => self.i2cp_listener.take(),
        }
        .ok_or(LiveError::NotConfigured)?;
        let mut service = service;
        let mut local_destination = service.local_destination;
        let i2cp_limit = |configured: u32| {
            if configured != 0 {
                configured
            } else {
                match self.config.bandwidth {
                    ghosts_i2p_core::config::Bandwidth::Limited(kbps) => kbps,
                    ghosts_i2p_core::config::Bandwidth::Unlimited => 0,
                }
            }
        };
        let i2cp_inbound = i2cp_limit(self.config.i2cp_inbound_limit);
        let i2cp_outbound = i2cp_limit(self.config.i2cp_outbound_limit);
        let result = (|| -> Result<(), LiveError> {
            loop {
                match service.listener.accept() {
                    Ok((mut stream, _)) => {
                        if self.client_conns.len() >= MAX_CLIENT_CONNECTIONS {
                            drop(stream);
                            continue;
                        }
                        stream.set_nodelay(true)?;
                        local_destination = self.note_destination_activity(local_destination);
                        service.local_destination = local_destination;
                        let id = self.next_client_id;
                        self.next_client_id = self.next_client_id.wrapping_add(1);
                        if id == 0 || TOKEN_CLIENT_BASE + id >= TOKEN_CONTROL_BASE {
                            self.next_client_id = 1;
                            drop(stream);
                            continue;
                        }
                        let token = Token(TOKEN_CLIENT_BASE + id);
                        self.poll.registry().register(
                            &mut stream,
                            token,
                            Interest::READABLE | Interest::WRITABLE,
                        )?;
                        let mode = match kind {
                            ServiceKind::Socks => ClientMode::Socks {
                                stage: SocksStage::Greeting,
                                local_destination,
                            },
                            ServiceKind::Http => ClientMode::Http { local_destination },
                            ServiceKind::Sam => ClientMode::Sam {
                                server: SamServer::new(self.address_book.clone()),
                                local_destination,
                                pending_send: None,
                            },
                            ServiceKind::I2cp => ClientMode::I2cp {
                                server: self.make_i2cp_server(i2cp_inbound, i2cp_outbound),
                                sessions: BTreeMap::new(),
                                next_incoming: 1,
                            },
                        };
                        self.client_conns
                            .insert(id, ClientConn::new(id, stream, mode));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        })();
        match kind {
            ServiceKind::Socks => self.socks_listener = Some(service),
            ServiceKind::Http => self.http_listener = Some(service),
            ServiceKind::Sam => self.sam_listener = Some(service),
            ServiceKind::I2cp => self.i2cp_listener = Some(service),
        }
        result
    }

    fn resolve_i2p_target(&self, host: &str) -> Option<I2pTarget> {
        let lower = host.to_ascii_lowercase();
        if !lower.ends_with(".i2p") || lower.len() > 255 {
            return None;
        }
        if let Ok(Some(blinded)) = self.address_book.resolve_b33(&lower) {
            return Some(I2pTarget::Blinded(blinded));
        }
        self.address_book
            .resolve(&lower)
            .ok()
            .flatten()
            .map(|hash| I2pTarget::Destination(Hash32::from_bytes(*hash.as_bytes())))
    }

    fn send_live_destination_payload(
        &mut self,
        local_destination: Hash32,
        target: Hash32,
        payload: &[u8],
    ) -> Result<(), LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        let wall = self.wall()?;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let message = Message::new(Kind::Data, Self::random_message_id()?, expires, payload)?;
        if self.destination_session_ready(local_destination, target) {
            self.send_destination_message(local_destination, target, &message)
        } else {
            self.start_destination_message(local_destination, target, &message)
        }
    }

    fn fail_pending(&mut self, conn: &mut ClientConn, open: &PendingOpen) {
        if let Some(sid) = open.stream_id
            && self.stream_state(sid) != Some(StreamState::Closed)
        {
            let _ = self.stream_reset(sid);
        }
        match &open.protocol {
            PendingProtocol::Socks5 => {
                let _ = conn.queue(&socks_proxy::socks5_reply(4));
            }
            PendingProtocol::Socks4 => {
                let _ = conn.queue(&socks_proxy::socks4_reply(false));
            }
            PendingProtocol::HttpConnect | PendingProtocol::HttpRequest(_) => {
                let _ = conn.queue(&http_proxy::error_response(502, "destination unavailable"));
            }
            PendingProtocol::Sam => {
                let _ = conn.queue(b"STREAM STATUS RESULT=CANT_CONNECT\n");
            }
            PendingProtocol::TcpForward | PendingProtocol::BobStream => {}
        }
        conn.close_after_write = true;
        conn.mode = ClientMode::Closing;
    }

    fn start_pending_target(
        &mut self,
        conn: &mut ClientConn,
        protocol: PendingProtocol,
        local_destination: Hash32,
        target: I2pTarget,
        preload: Vec<u8>,
    ) {
        self.start_pending_target_silent(conn, protocol, local_destination, target, preload, false);
    }

    fn start_pending_target_silent(
        &mut self,
        conn: &mut ClientConn,
        protocol: PendingProtocol,
        local_destination: Hash32,
        target: I2pTarget,
        preload: Vec<u8>,
        silent: bool,
    ) {
        let (target, blinded) = match target {
            I2pTarget::Destination(hash) => (hash, None),
            I2pTarget::Blinded(blinded) => (Hash32::from_bytes([0; 32]), Some(blinded)),
        };
        conn.read_buf.clear();
        conn.mode = ClientMode::Pending {
            open: PendingOpen {
                protocol,
                local_destination,
                target,
                blinded,
                stream_id: None,
                lookup_started: false,
                silent,
                preload,
            },
            deadline: Instant::now() + CLIENT_OPEN_TIMEOUT,
        };
    }

    fn begin_socks_request(
        &mut self,
        conn: &mut ClientConn,
        local_destination: Hash32,
        request: SocksRequest,
        socks5: bool,
    ) {
        let failed = || {
            if socks5 {
                socks_proxy::socks5_reply(1)
            } else {
                socks_proxy::socks4_reply(false)
            }
        };
        let host = match socks_proxy::require_i2p_host(&request) {
            Ok(host) => host,
            Err(error) => {
                let Some(outproxy) = self.socks_outproxy else {
                    let reply = if socks5 {
                        socks_proxy::socks5_error_reply(error)
                    } else {
                        socks_proxy::socks4_reply(false)
                    };
                    let _ = conn.queue(&reply);
                    conn.close_after_write = true;
                    conn.mode = ClientMode::Closing;
                    return;
                };
                if !valid_socks_outproxy_host(&request.host) {
                    let _ = conn.queue(&failed());
                    conn.close_after_write = true;
                    conn.mode = ClientMode::Closing;
                    return;
                }
                let mut upstream = match TcpStream::connect(outproxy) {
                    Ok(stream) => stream,
                    Err(_) => {
                        let _ = conn.queue(&failed());
                        conn.close_after_write = true;
                        conn.mode = ClientMode::Closing;
                        return;
                    }
                };
                let token = Token(super::TOKEN_PROXY_BASE + conn.id);
                if self
                    .poll
                    .registry()
                    .register(
                        &mut upstream,
                        token,
                        Interest::READABLE | Interest::WRITABLE,
                    )
                    .is_err()
                {
                    let _ = conn.queue(&failed());
                    conn.close_after_write = true;
                    conn.mode = ClientMode::Closing;
                    return;
                }
                conn.upstream = Some(upstream);
                conn.upstream_write_buf.clear();
                conn.upstream_write_offset = 0;
                conn.upstream_read_buf.clear();
                conn.outproxy = Some(OutproxyState {
                    stage: OutproxyStage::Connecting,
                    host: request.host.to_ascii_lowercase(),
                    port: request.port,
                    socks5,
                    client_eof: false,
                });
                conn.mode = ClientMode::Outproxy;
                return;
            }
        };
        let Some(target) = self.resolve_i2p_target(&host) else {
            let code = if socks5 {
                socks_proxy::socks5_reply(4)
            } else {
                socks_proxy::socks4_reply(false)
            };
            let _ = conn.queue(&code);
            conn.close_after_write = true;
            conn.mode = ClientMode::Closing;
            return;
        };
        let preload = std::mem::take(&mut conn.read_buf);
        self.start_pending_target(
            conn,
            if socks5 {
                PendingProtocol::Socks5
            } else {
                PendingProtocol::Socks4
            },
            local_destination,
            target,
            preload,
        );
    }

    fn client_process(&mut self, conn: &mut ClientConn) -> Result<(), LiveError> {
        let mode = std::mem::replace(&mut conn.mode, ClientMode::Closing);
        match mode {
            ClientMode::Socks {
                mut stage,
                local_destination,
            } => {
                if stage == SocksStage::Greeting {
                    if conn.read_buf.is_empty() {
                        conn.mode = ClientMode::Socks {
                            stage,
                            local_destination,
                        };
                        return Ok(());
                    }
                    match conn.read_buf[0] {
                        5 => match socks_proxy::greeting(&conn.read_buf) {
                            Ok(None) => {
                                conn.mode = ClientMode::Socks {
                                    stage,
                                    local_destination,
                                };
                                return Ok(());
                            }
                            Ok(Some([5, 0])) => {
                                let n = 2 + usize::from(conn.read_buf[1]);
                                conn.read_buf.drain(..n);
                                conn.queue(&[5, 0])?;
                                stage = SocksStage::Request5;
                            }
                            Ok(Some(_)) | Err(_) => {
                                conn.queue(&[5, 0xff])?;
                                conn.close_after_write = true;
                                conn.mode = ClientMode::Closing;
                                return Ok(());
                            }
                        },
                        4 => stage = SocksStage::Request4,
                        _ => return Ok(()),
                    }
                }
                if stage == SocksStage::Request4 {
                    match socks_proxy::parse_v4_request(&conn.read_buf) {
                        Ok(None) => {
                            conn.mode = ClientMode::Socks {
                                stage,
                                local_destination,
                            };
                            return Ok(());
                        }
                        Ok(Some(request)) => {
                            if let Some(consumed) = socks4_consumed(&conn.read_buf) {
                                conn.read_buf.drain(..consumed);
                            }
                            self.begin_socks_request(conn, local_destination, request, false);
                            return Ok(());
                        }
                        Err(_) => {
                            conn.queue(&socks_proxy::socks4_reply(false))?;
                            conn.close_after_write = true;
                            conn.mode = ClientMode::Closing;
                            return Ok(());
                        }
                    }
                }
                if stage == SocksStage::Request5 {
                    match socks_proxy::parse_v5_request(&conn.read_buf) {
                        Ok(None) => {
                            conn.mode = ClientMode::Socks {
                                stage,
                                local_destination,
                            };
                            return Ok(());
                        }
                        Ok(Some(request)) => {
                            if let Some(consumed) = socks5_consumed(&conn.read_buf) {
                                conn.read_buf.drain(..consumed);
                            }
                            self.begin_socks_request(conn, local_destination, request, true);
                            return Ok(());
                        }
                        Err(error) => {
                            conn.queue(&socks_proxy::socks5_error_reply(error))?;
                            conn.close_after_write = true;
                            conn.mode = ClientMode::Closing;
                            return Ok(());
                        }
                    }
                }
                conn.mode = ClientMode::Socks {
                    stage,
                    local_destination,
                };
                Ok(())
            }
            ClientMode::Http { local_destination } => {
                let Some(header_end) = find_header_end(&conn.read_buf) else {
                    if conn.read_buf.len() > 64 * 1024 {
                        conn.queue(&http_proxy::error_response(431, "request too large"))?;
                        conn.close_after_write = true;
                        conn.mode = ClientMode::Closing;
                    } else {
                        conn.mode = ClientMode::Http { local_destination };
                    }
                    return Ok(());
                };
                let parsed = parse_proxy_request_with_policy(
                    &conn.read_buf[..header_end],
                    &HttpLimits::default(),
                    self.config.httpproxy_outproxy.is_some(),
                );
                let mut request = match parsed {
                    Ok(Some(request)) => request,
                    Ok(None) => {
                        conn.mode = ClientMode::Http { local_destination };
                        return Ok(());
                    }
                    Err(error) => {
                        let code = match error {
                            http_proxy::Error::TooLarge => 431,
                            http_proxy::Error::NonI2pTarget
                            | http_proxy::Error::InvalidHost
                            | http_proxy::Error::CredentialInUrl => 403,
                            _ => 400,
                        };
                        conn.queue(&http_proxy::error_response(code, "bad request"))?;
                        conn.close_after_write = true;
                        conn.mode = ClientMode::Closing;
                        return Ok(());
                    }
                };
                if self.config.httpproxy_addresshelper && request.i2p && !request.connect {
                    let mut target_url = ghosts_i2p_core::http::Url::default();
                    if target_url.parse(&request.target) {
                        let params = target_url.parse_query();
                        if let Some(helper) = params.get("i2paddresshelper") {
                            let line = format!("{}={}", request.host, helper);
                            if self.address_book.load_text(&line, false).is_err() {
                                let _ = conn.queue(&http_proxy::error_response(
                                    400,
                                    "invalid address helper",
                                ));
                                conn.close_after_write = true;
                                conn.mode = ClientMode::Closing;
                                return Ok(());
                            }
                            if self.config.persist_addressbook && self.save_address_book().is_err()
                            {
                                let _ = conn.queue(&http_proxy::error_response(
                                    500,
                                    "cannot persist address helper",
                                ));
                                conn.close_after_write = true;
                                conn.mode = ClientMode::Closing;
                                return Ok(());
                            }
                            let kept: Vec<&str> = target_url
                                .query
                                .split('&')
                                .filter(|token| {
                                    !token.is_empty()
                                        && !token.split('=').next().is_some_and(|key| {
                                            key.eq_ignore_ascii_case("i2paddresshelper")
                                        })
                                })
                                .collect();
                            target_url.has_query = !kept.is_empty();
                            target_url.query = kept.join("&");
                            request.target = target_url.to_request_target();
                        }
                    }
                }
                let target = if request.i2p {
                    let Some(target) = self.resolve_i2p_target(&request.host) else {
                        conn.queue(&http_proxy::error_response(
                            502,
                            "destination name not found",
                        ))?;
                        conn.close_after_write = true;
                        conn.mode = ClientMode::Closing;
                        return Ok(());
                    };
                    target
                } else {
                    let Some(outproxy) = self.config.httpproxy_outproxy.as_deref() else {
                        conn.queue(&http_proxy::error_response(502, "outproxy not configured"))?;
                        conn.close_after_write = true;
                        conn.mode = ClientMode::Closing;
                        return Ok(());
                    };
                    let mut url = ghosts_i2p_core::http::Url::default();
                    if !url.parse(outproxy) {
                        conn.queue(&http_proxy::error_response(502, "invalid outproxy"))?;
                        conn.close_after_write = true;
                        conn.mode = ClientMode::Closing;
                        return Ok(());
                    }
                    let Some(target) = self.resolve_i2p_target(&url.host) else {
                        conn.queue(&http_proxy::error_response(
                            502,
                            "outproxy destination not found",
                        ))?;
                        conn.close_after_write = true;
                        conn.mode = ClientMode::Closing;
                        return Ok(());
                    };
                    target
                };
                let extra = conn.read_buf.split_off(header_end);
                conn.read_buf.clear();
                if request.connect && request.i2p {
                    self.start_pending_target(
                        conn,
                        PendingProtocol::HttpConnect,
                        local_destination,
                        target,
                        extra,
                    );
                } else {
                    let authority = |host: &str, port: u16| {
                        let host = if host.contains(':') {
                            format!("[{host}]")
                        } else {
                            host.to_owned()
                        };
                        if port == 80 {
                            host
                        } else {
                            format!("{host}:{port}")
                        }
                    };
                    let request_target = if request.connect {
                        authority(&request.host, request.port)
                    } else if request.i2p {
                        request.target.clone()
                    } else {
                        format!(
                            "http://{}{}",
                            authority(&request.host, request.port),
                            request.target
                        )
                    };
                    let mut bytes =
                        format!("{} {request_target} HTTP/1.1\r\n", request.method).into_bytes();
                    for (name, value) in &request.headers {
                        if !self.config.httpproxy_senduseragent
                            && name.eq_ignore_ascii_case("user-agent")
                        {
                            continue;
                        }
                        bytes.extend_from_slice(name.as_bytes());
                        bytes.extend_from_slice(b": ");
                        bytes.extend_from_slice(value.as_bytes());
                        bytes.extend_from_slice(b"\r\n");
                    }
                    bytes.extend_from_slice(b"\r\n");
                    bytes.extend_from_slice(&extra);
                    self.start_pending_target(
                        conn,
                        PendingProtocol::HttpRequest(bytes),
                        local_destination,
                        target,
                        Vec::new(),
                    );
                }
                Ok(())
            }
            ClientMode::Sam {
                mut server,
                local_destination: _local_destination,
                mut pending_send,
            } => loop {
                if let Some(pending) = pending_send.as_mut() {
                    let remaining = pending.size.saturating_sub(pending.payload.len());
                    if remaining > 0 {
                        let take = remaining.min(conn.read_buf.len());
                        pending.payload.extend(conn.read_buf.drain(..take));
                    }
                    if pending.payload.len() < pending.size {
                        conn.mode = ClientMode::Sam {
                            server,
                            local_destination: _local_destination,
                            pending_send,
                        };
                        return Ok(());
                    }
                    let pending = pending_send.take().expect("pending send");
                    let _ = self.send_sam_datagram(
                        pending.local_destination,
                        pending.target,
                        pending.style,
                        &pending.payload,
                        0,
                        0,
                    );
                    continue;
                }
                let Some(pos) = conn.read_buf.iter().position(|byte| *byte == b'\n') else {
                    if conn.read_buf.len() > SAM_MAX_LINE * 2 {
                        conn.queue(b"ERROR RESULT=LINE_TOO_LONG\n")?;
                        conn.close_after_write = true;
                        conn.mode = ClientMode::Closing;
                    } else {
                        conn.mode = ClientMode::Sam {
                            server,
                            local_destination: _local_destination,
                            pending_send,
                        };
                    }
                    return Ok(());
                };
                let mut line_bytes: Vec<u8> = conn.read_buf.drain(..=pos).collect();
                line_bytes.pop();
                if line_bytes.last() == Some(&b'\r') {
                    line_bytes.pop();
                }
                if line_bytes.len() > SAM_MAX_LINE || !line_bytes.is_ascii() {
                    conn.queue(b"ERROR RESULT=INVALID\n")?;
                    continue;
                }
                let line = String::from_utf8_lossy(&line_bytes).into_owned();
                let tokens: Vec<&str> = line.split_whitespace().collect();
                let command = tokens
                    .first()
                    .map(|s| s.to_ascii_uppercase())
                    .unwrap_or_default();
                let sub = tokens
                    .get(1)
                    .map(|s| s.to_ascii_uppercase())
                    .unwrap_or_default();
                if command == "STREAM" && sub == "CONNECT" {
                    let silent = match sam_param(&tokens, "SILENT") {
                        Some(value) if value.eq_ignore_ascii_case("true") => true,
                        Some(value) if value.eq_ignore_ascii_case("false") => false,
                        Some(_) => {
                            conn.queue(
                                b"STREAM STATUS RESULT=I2P_ERROR MESSAGE=\"Invalid SILENT\"\n",
                            )?;
                            continue;
                        }
                        None => false,
                    };
                    let id = sam_param(&tokens, "ID").unwrap_or_default();
                    let Some(session) = self.sam_sessions.get(&id).cloned() else {
                        conn.queue(b"STREAM STATUS RESULT=INVALID_ID\n")?;
                        continue;
                    };
                    if session.style != Style::Stream {
                        conn.queue(b"STREAM STATUS RESULT=INVALID_ID\n")?;
                        continue;
                    }
                    let destination = sam_param(&tokens, "DESTINATION").unwrap_or_default();
                    let target = if let Ok(target) = decode_destination(&destination) {
                        I2pTarget::Destination(Hash32::from_bytes(*target.as_bytes()))
                    } else if destination.to_ascii_lowercase().ends_with(".i2p") {
                        let Some(target) = self.resolve_i2p_target(&destination) else {
                            conn.queue(b"STREAM STATUS RESULT=INVALID_KEY\n")?;
                            continue;
                        };
                        target
                    } else {
                        conn.queue(b"STREAM STATUS RESULT=INVALID_KEY\n")?;
                        continue;
                    };
                    let preload = std::mem::take(&mut conn.read_buf);
                    self.start_pending_target_silent(
                        conn,
                        PendingProtocol::Sam,
                        session.destination,
                        target,
                        preload,
                        silent,
                    );
                    return Ok(());
                }
                if command == "STREAM" && sub == "ACCEPT" {
                    let silent = match sam_param(&tokens, "SILENT") {
                        Some(value) if value.eq_ignore_ascii_case("true") => true,
                        Some(value) if value.eq_ignore_ascii_case("false") => false,
                        Some(_) => {
                            conn.queue(
                                b"STREAM STATUS RESULT=I2P_ERROR MESSAGE=\"Invalid SILENT\"\n",
                            )?;
                            continue;
                        }
                        None => false,
                    };
                    let id = sam_param(&tokens, "ID").unwrap_or_default();
                    let Some(session) = self.sam_sessions.get(&id).cloned() else {
                        conn.queue(b"STREAM STATUS RESULT=INVALID_ID\n")?;
                        continue;
                    };
                    if session.style != Style::Stream {
                        conn.queue(b"STREAM STATUS RESULT=INVALID_ID\n")?;
                        continue;
                    }
                    conn.mode = ClientMode::SamAccept {
                        local_destination: session.destination,
                        silent,
                    };
                    return Ok(());
                }
                if command == "SESSION" && (sub == "CREATE" || sub == "ADD") {
                    let id = sam_param(&tokens, "ID").unwrap_or_default();
                    if !id.is_empty() && self.sam_sessions.contains_key(&id) {
                        conn.queue(b"SESSION STATUS RESULT=DUPLICATED_ID\n")?;
                        continue;
                    }
                    let destination = sam_param(&tokens, "DESTINATION").unwrap_or_default();
                    let mut effective_line = line.clone();
                    let mut transient_hash = None;
                    if sub == "CREATE"
                        && (destination.is_empty() || destination.eq_ignore_ascii_case("TRANSIENT"))
                    {
                        let Ok(hash) = self.create_transient_local_destination() else {
                            conn.queue(b"SESSION STATUS RESULT=I2P_ERROR\n")?;
                            continue;
                        };
                        let Ok(public) = self.local_destination_public(hash) else {
                            conn.queue(b"SESSION STATUS RESULT=I2P_ERROR\n")?;
                            continue;
                        };
                        let Ok(public_b64) = encode_b64(&public) else {
                            conn.queue(b"SESSION STATUS RESULT=I2P_ERROR\n")?;
                            continue;
                        };
                        transient_hash = Some(hash);
                        effective_line = format!("{line} DESTINATION={public_b64}");
                    } else if !destination.is_empty()
                        && let Ok(hash) = decode_destination(&destination)
                        && !self
                            .local_destinations
                            .contains_key(&Hash32::from_bytes(*hash.as_bytes()))
                    {
                        conn.queue(b"SESSION STATUS RESULT=INVALID_DESTINATION\n")?;
                        continue;
                    }
                    let style_name = sam_param(&tokens, "STYLE")
                        .unwrap_or_else(|| "STREAM".to_owned())
                        .to_ascii_uppercase();
                    let datagram_or_raw = style_name == "RAW" || style_name.starts_with("DATAGRAM");
                    let host_param = sam_param(&tokens, "HOST");
                    let port_param = sam_param(&tokens, "PORT");
                    let mut udp_forward = None;
                    if datagram_or_raw && (host_param.is_some() || port_param.is_some()) {
                        let Some(host) = host_param else {
                            conn.queue(b"SESSION STATUS RESULT=I2P_ERROR\n")?;
                            continue;
                        };
                        let Some(port) = port_param else {
                            conn.queue(b"SESSION STATUS RESULT=I2P_ERROR\n")?;
                            continue;
                        };
                        let Ok(ip) = host.parse::<IpAddr>() else {
                            conn.queue(b"SESSION STATUS RESULT=I2P_ERROR\n")?;
                            continue;
                        };
                        let Ok(port) = port.parse::<u16>() else {
                            conn.queue(b"SESSION STATUS RESULT=I2P_ERROR\n")?;
                            continue;
                        };
                        if port == 0 {
                            conn.queue(b"SESSION STATUS RESULT=I2P_ERROR\n")?;
                            continue;
                        }
                        udp_forward = Some(SocketAddr::new(ip, port));
                    }
                    let master_destination = if sub == "ADD" {
                        self.sam_sessions
                            .values()
                            .find(|session| {
                                session.owner == conn.id && session.style == Style::Master
                            })
                            .map(|session| session.destination)
                    } else {
                        None
                    };
                    let reply = server.handle_line(&effective_line);
                    if reply.starts_with("SESSION STATUS RESULT=OK") && !id.is_empty() {
                        let destination_hash =
                            transient_hash.or(master_destination).or_else(|| {
                                server
                                    .session_destination(&id)
                                    .and_then(|encoded| decode_destination(encoded).ok())
                                    .map(|hash| Hash32::from_bytes(*hash.as_bytes()))
                            });
                        if let Some(destination) = destination_hash {
                            let style = server.session_style(&id).unwrap_or(Style::Stream);
                            let master = server.session_info(&id).and_then(|info| info.master);
                            self.sam_sessions.insert(
                                id,
                                SamSessionState {
                                    destination,
                                    style,
                                    udp_forward,
                                    owner: conn.id,
                                    master,
                                },
                            );
                        }
                    }
                    conn.queue(format!("{reply}\n").as_bytes())?;
                    continue;
                }
                if command == "SESSION" && sub == "REMOVE" {
                    let id = sam_param(&tokens, "ID").unwrap_or_default();
                    if let Some(session) = self.sam_sessions.get(&id)
                        && session.owner != conn.id
                    {
                        conn.queue(b"SESSION STATUS RESULT=INVALID_ID\n")?;
                        continue;
                    }
                    let reply = server.handle_line(&line);
                    if reply.starts_with("SESSION STATUS RESULT=OK") {
                        self.sam_sessions.remove(&id);
                        self.sam_sessions
                            .retain(|_, session| session.master.as_deref() != Some(id.as_str()));
                    }
                    conn.queue(format!("{reply}\n").as_bytes())?;
                    continue;
                }
                if (command == "DATAGRAM" || command == "RAW") && sub == "SEND" {
                    let Some((kind, request)) = parse_sam_send(&line) else {
                        continue;
                    };
                    let Some(session) = self.sam_sessions.get(&request.session).cloned() else {
                        continue;
                    };
                    let style = match (kind, session.style) {
                        (SendKind::Raw, Style::Raw) => Style::Raw,
                        (SendKind::Datagram, Style::Datagram(version)) => Style::Datagram(version),
                        _ => continue,
                    };
                    let target = if request.destination.contains(".i2p") {
                        match self.resolve_i2p_target(&request.destination) {
                            Some(I2pTarget::Destination(hash)) => Some(hash),
                            Some(I2pTarget::Blinded(blinded)) => {
                                self.blinded_destination_resolved(&blinded)
                            }
                            None => None,
                        }
                    } else {
                        decode_destination(&request.destination)
                            .ok()
                            .map(|hash| Hash32::from_bytes(*hash.as_bytes()))
                    };
                    let Some(target) = target else {
                        continue;
                    };
                    pending_send = Some(SamPendingSend {
                        local_destination: session.destination,
                        target,
                        style,
                        size: request.size,
                        payload: Vec::with_capacity(request.size),
                    });
                    continue;
                }
                let reply = server.handle_line(&line);
                conn.queue(format!("{reply}\n").as_bytes())?;
                if command == "QUIT" {
                    conn.close_after_write = true;
                    conn.mode = ClientMode::Closing;
                    return Ok(());
                }
            },
            ClientMode::Bob { mut session } => loop {
                let Some(pos) = conn.read_buf.iter().position(|byte| *byte == b'\n') else {
                    if conn.read_buf.len() > BOB_MAX_LINE * 2 {
                        conn.close_after_write = true;
                        conn.mode = ClientMode::Closing;
                    } else {
                        conn.mode = ClientMode::Bob { session };
                    }
                    return Ok(());
                };
                let mut line_bytes: Vec<u8> = conn.read_buf.drain(..=pos).collect();
                line_bytes.pop();
                if line_bytes.last() == Some(&b'\r') {
                    line_bytes.pop();
                }
                if line_bytes.len() > BOB_MAX_LINE || !line_bytes.is_ascii() {
                    conn.queue(b"ERROR invalid command\n")?;
                    continue;
                }
                let line = String::from_utf8_lossy(&line_bytes).into_owned();
                let reply = session.handle_line(self, &line);
                for reply_line in reply.lines {
                    conn.queue(reply_line.as_bytes())?;
                    conn.queue(b"\n")?;
                }
                if reply.close {
                    conn.close_after_write = true;
                    conn.mode = ClientMode::Closing;
                    return Ok(());
                }
            },
            ClientMode::BobInboundAddress { local_destination } => {
                let Some(pos) = conn.read_buf.iter().position(|byte| *byte == b'\n') else {
                    if conn.read_buf.len() > BOB_MAX_LINE {
                        conn.close_after_write = true;
                        conn.mode = ClientMode::Closing;
                    } else {
                        conn.mode = ClientMode::BobInboundAddress { local_destination };
                    }
                    return Ok(());
                };
                let mut line_bytes: Vec<u8> = conn.read_buf.drain(..=pos).collect();
                line_bytes.pop();
                if line_bytes.last() == Some(&b'\r') {
                    line_bytes.pop();
                }
                if line_bytes.is_empty()
                    || line_bytes.len() > BOB_MAX_LINE
                    || !line_bytes.is_ascii()
                {
                    conn.close_after_write = true;
                    conn.mode = ClientMode::Closing;
                    return Ok(());
                }
                let address = String::from_utf8_lossy(&line_bytes).into_owned();
                let target = if let Ok(hash) = decode_destination(&address) {
                    Some(I2pTarget::Destination(Hash32::from_bytes(*hash.as_bytes())))
                } else if address.to_ascii_lowercase().ends_with(".i2p") {
                    self.resolve_i2p_target(&address)
                } else {
                    None
                };
                let Some(target) = target else {
                    conn.close_after_write = true;
                    conn.mode = ClientMode::Closing;
                    return Ok(());
                };
                let preload = std::mem::take(&mut conn.read_buf);
                self.start_pending_target_silent(
                    conn,
                    PendingProtocol::BobStream,
                    local_destination,
                    target,
                    preload,
                    false,
                );
                Ok(())
            }
            ClientMode::I2cp {
                mut server,
                mut sessions,
                next_incoming,
            } => {
                let data = std::mem::take(&mut conn.read_buf);
                let frames = match server.framer_mut().feed(&data) {
                    Ok(frames) => frames,
                    Err(_) => {
                        conn.close_after_write = true;
                        conn.mode = ClientMode::Closing;
                        return Ok(());
                    }
                };
                let now_ms = self.wall()?.millis();
                for (kind, payload) in frames {
                    if kind == CREATE_SESSION {
                        let identity_hash = IdentityEx::from_bytes(&payload)
                            .ok()
                            .map(|(id, _)| Hash32::from_bytes(*id.ident_hash().as_bytes()));
                        let Some(identity_hash) = identity_hash else {
                            for response in server.handle(kind, &payload, now_ms)? {
                                conn.queue(&response)?;
                            }
                            continue;
                        };
                        if !self.local_destinations.contains_key(&identity_hash) {
                            let frame = encode_frame(SESSION_STATUS, &[0, 0, STATUS_REFUSED])?;
                            conn.queue(&frame)?;
                            continue;
                        }
                        for response in server.handle(kind, &payload, now_ms)? {
                            if response.len() >= 8
                                && response[4] == SESSION_STATUS
                                && response[7] == STATUS_CREATED
                            {
                                let sid = u16::from_be_bytes([response[5], response[6]]);
                                let applied =
                                    server.session_options(sid).cloned().is_none_or(|options| {
                                        self.apply_i2cp_session_options(identity_hash, &options)
                                    });
                                if applied {
                                    sessions.insert(sid, identity_hash);
                                    conn.queue(&response)?;
                                } else {
                                    let _ =
                                        server.handle(DESTROY_SESSION, &sid.to_be_bytes(), now_ms);
                                    let frame = encode_frame(
                                        SESSION_STATUS,
                                        &[response[5], response[6], STATUS_REFUSED],
                                    )?;
                                    conn.queue(&frame)?;
                                }
                                continue;
                            }
                            conn.queue(&response)?;
                        }
                        continue;
                    }
                    let responses = server.handle(kind, &payload, now_ms)?;
                    if kind == RECONFIGURE_SESSION
                        && payload.len() >= 2
                        && responses.iter().any(|response| {
                            response.len() >= 8
                                && response[4] == SESSION_STATUS
                                && response[7] == STATUS_UPDATED
                        })
                    {
                        let sid = u16::from_be_bytes([payload[0], payload[1]]);
                        if let Some(&destination) = sessions.get(&sid)
                            && let Ok(options) = I2cpServer::parse_signed_options(&payload[2..])
                        {
                            let _ = self.apply_i2cp_session_options(destination, &options);
                        }
                    }
                    if kind == DESTROY_SESSION
                        && payload.len() >= 2
                        && responses.iter().any(|response| {
                            response.len() >= 8
                                && response[4] == SESSION_STATUS
                                && response[7] == STATUS_DESTROYED
                        })
                    {
                        let sid = u16::from_be_bytes([payload[0], payload[1]]);
                        sessions.remove(&sid);
                    }
                    for response in responses {
                        conn.queue(&response)?;
                    }
                    if kind == SEND_MESSAGE {
                        for message in server.take_outgoing() {
                            let Some(&local_destination) = sessions.get(&message.session) else {
                                continue;
                            };
                            let target = Hash32::from_bytes(*message.destination.as_bytes());
                            let _ = self.send_live_destination_payload(
                                local_destination,
                                target,
                                &message.payload,
                            );
                        }
                    }
                }
                conn.mode = ClientMode::I2cp {
                    server,
                    sessions,
                    next_incoming,
                };
                Ok(())
            }
            ClientMode::Pending { open, deadline } => {
                conn.mode = ClientMode::Pending { open, deadline };
                Ok(())
            }
            ClientMode::SamAccept {
                local_destination,
                silent,
            } => {
                conn.mode = ClientMode::SamAccept {
                    local_destination,
                    silent,
                };
                Ok(())
            }
            ClientMode::Relay {
                stream_id,
                local_destination,
                remote,
                client_eof,
            } => {
                conn.mode = ClientMode::Relay {
                    stream_id,
                    local_destination,
                    remote,
                    client_eof,
                };
                Ok(())
            }
            ClientMode::Outproxy => {
                conn.mode = ClientMode::Outproxy;
                Ok(())
            }
            ClientMode::Closing => {
                conn.mode = ClientMode::Closing;
                Ok(())
            }
        }
    }

    fn fail_socks_outproxy(conn: &mut ClientConn, code: u8) {
        let socks5 = conn.outproxy.as_ref().is_some_and(|state| state.socks5);
        let response = if socks5 {
            socks_proxy::socks5_reply(code)
        } else {
            socks_proxy::socks4_reply(false)
        };
        let _ = conn.queue(&response);
        conn.close_after_write = true;
        conn.mode = ClientMode::Closing;
        conn.upstream = None;
        conn.outproxy = None;
        conn.upstream_write_buf.clear();
        conn.upstream_write_offset = 0;
        conn.upstream_read_buf.clear();
    }

    fn close_socks_outproxy(conn: &mut ClientConn) {
        conn.close_after_write = true;
        conn.mode = ClientMode::Closing;
        conn.upstream = None;
        conn.outproxy = None;
        conn.upstream_write_buf.clear();
        conn.upstream_write_offset = 0;
        conn.upstream_read_buf.clear();
    }

    pub(super) fn client_outproxy_event(
        &mut self,
        id: usize,
        readable: bool,
        writable: bool,
    ) -> Result<(), LiveError> {
        let Some(mut conn) = self.client_conns.remove(&id) else {
            return Ok(());
        };
        let keep = self
            .client_outproxy_conn(&mut conn, readable, writable)
            .unwrap_or(false);
        if keep {
            let _ = conn.flush();
            if conn.close_after_write && conn.write_empty() {
                self.cleanup_client(&conn);
                return Ok(());
            }
            self.client_conns.insert(id, conn);
        } else {
            self.cleanup_client(&conn);
        }
        Ok(())
    }

    fn client_outproxy_conn(
        &mut self,
        conn: &mut ClientConn,
        readable: bool,
        writable: bool,
    ) -> Result<bool, LiveError> {
        let Some(stage) = conn.outproxy.as_ref().map(|state| state.stage) else {
            return Ok(false);
        };
        if stage == OutproxyStage::Connecting && (readable || writable) {
            let Some(upstream) = conn.upstream.as_ref() else {
                return Ok(false);
            };
            match upstream.take_error() {
                Ok(Some(_)) | Err(_) => {
                    Self::fail_socks_outproxy(conn, 1);
                    return Ok(true);
                }
                Ok(None) => {}
            }
            conn.queue_upstream(&[5, 1, 0])?;
            if !conn.flush_upstream()? {
                Self::fail_socks_outproxy(conn, 1);
                return Ok(true);
            }
            if let Some(state) = conn.outproxy.as_mut() {
                state.stage = OutproxyStage::AwaitGreeting;
            }
        }
        let stage = conn
            .outproxy
            .as_ref()
            .map_or(OutproxyStage::Connecting, |state| state.stage);
        if writable
            && stage != OutproxyStage::Connecting
            && conn.upstream.is_some()
            && !conn.flush_upstream()?
            && matches!(stage, OutproxyStage::Relay)
        {
            Self::close_socks_outproxy(conn);
            return Ok(true);
        }
        if !readable || conn.outproxy.is_none() {
            return Ok(true);
        }
        let mut eof = false;
        loop {
            let mut buffer = [0u8; 4096];
            let result = match conn.upstream.as_mut() {
                Some(upstream) => upstream.read(&mut buffer),
                None => return Ok(false),
            };
            match result {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    conn.last_activity = Instant::now();
                    if conn.upstream_read_buf.len() + n > MAX_WRITE_BUFFER {
                        Self::fail_socks_outproxy(conn, 1);
                        return Ok(true);
                    }
                    conn.upstream_read_buf.extend_from_slice(&buffer[..n]);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        let stage = conn
            .outproxy
            .as_ref()
            .map_or(OutproxyStage::Connecting, |state| state.stage);
        match stage {
            OutproxyStage::AwaitGreeting => {
                if conn.upstream_read_buf.len() < 2 {
                    if eof {
                        Self::fail_socks_outproxy(conn, 1);
                    }
                    return Ok(true);
                }
                if conn.upstream_read_buf[0] != 5 || conn.upstream_read_buf[1] != 0 {
                    Self::fail_socks_outproxy(conn, 1);
                    return Ok(true);
                }
                conn.upstream_read_buf.drain(..2);
                let Some(state) = conn.outproxy.as_ref() else {
                    return Ok(false);
                };
                let Some(request) = socks5_upstream_connect_request(&state.host, state.port) else {
                    Self::fail_socks_outproxy(conn, 1);
                    return Ok(true);
                };
                conn.queue_upstream(&request)?;
                if !conn.flush_upstream()? {
                    Self::fail_socks_outproxy(conn, 1);
                    return Ok(true);
                }
                if let Some(state) = conn.outproxy.as_mut() {
                    state.stage = OutproxyStage::AwaitConnect;
                }
                if eof {
                    Self::fail_socks_outproxy(conn, 1);
                }
            }
            OutproxyStage::AwaitConnect => match socks5_reply_total(&conn.upstream_read_buf) {
                Ok(Some(total)) => {
                    let code = conn.upstream_read_buf[1];
                    conn.upstream_read_buf.drain(..total);
                    if code != 0 {
                        let code = if (1..=8).contains(&code) { code } else { 1 };
                        Self::fail_socks_outproxy(conn, code);
                        return Ok(true);
                    }
                    let socks5 = conn.outproxy.as_ref().is_some_and(|state| state.socks5);
                    let response = if socks5 {
                        socks_proxy::socks5_reply(0)
                    } else {
                        socks_proxy::socks4_reply(true)
                    };
                    conn.queue(&response)?;
                    let leftover = std::mem::take(&mut conn.upstream_read_buf);
                    if !leftover.is_empty() {
                        conn.queue(&leftover)?;
                    }
                    let buffered = std::mem::take(&mut conn.read_buf);
                    if !buffered.is_empty() {
                        conn.queue_upstream(&buffered)?;
                        if !conn.flush_upstream()? {
                            Self::close_socks_outproxy(conn);
                            return Ok(true);
                        }
                    }
                    if let Some(state) = conn.outproxy.as_mut() {
                        state.stage = OutproxyStage::Relay;
                    }
                    if eof {
                        conn.close_after_write = true;
                        conn.mode = ClientMode::Closing;
                        conn.upstream = None;
                        conn.outproxy = None;
                    }
                }
                Ok(None) => {
                    if eof {
                        Self::fail_socks_outproxy(conn, 1);
                    }
                }
                Err(()) => {
                    Self::fail_socks_outproxy(conn, 1);
                }
            },
            OutproxyStage::Relay => {
                let data = std::mem::take(&mut conn.upstream_read_buf);
                if !data.is_empty() {
                    conn.queue(&data)?;
                }
                if eof {
                    conn.close_after_write = true;
                    conn.mode = ClientMode::Closing;
                    conn.upstream = None;
                    conn.outproxy = None;
                }
            }
            OutproxyStage::Connecting => {}
        }
        Ok(!conn.close_after_write || !conn.write_empty())
    }

    pub(super) fn client_readable(&mut self, id: usize) -> Result<(), LiveError> {
        let Some(mut conn) = self.client_conns.remove(&id) else {
            return Ok(());
        };
        let keep = self.client_readable_conn(&mut conn).unwrap_or_default();
        if keep {
            let _ = conn.flush();
            if conn.close_after_write && conn.write_empty() {
                self.cleanup_client(&conn);
                return Ok(());
            }
            self.client_conns.insert(id, conn);
        } else {
            self.cleanup_client(&conn);
        }
        Ok(())
    }

    fn client_readable_conn(&mut self, conn: &mut ClientConn) -> Result<bool, LiveError> {
        let mut eof = false;
        loop {
            let mut buffer = [0u8; 4096];
            match conn.stream.read(&mut buffer) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    conn.last_activity = Instant::now();
                    if let ClientMode::Relay { stream_id, .. } = &conn.mode {
                        let stream_id = *stream_id;
                        self.stream_write(stream_id, &buffer[..n])?;
                    } else if matches!(conn.mode, ClientMode::Outproxy)
                        && conn
                            .outproxy
                            .as_ref()
                            .is_some_and(|state| state.stage == OutproxyStage::Relay)
                    {
                        conn.queue_upstream(&buffer[..n])?;
                        let _ = conn.flush_upstream();
                    } else {
                        if conn.read_buf.len() + n > MAX_CLIENT_READ {
                            return Ok(false);
                        }
                        conn.read_buf.extend_from_slice(&buffer[..n]);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        if !matches!(conn.mode, ClientMode::Relay { .. } | ClientMode::Outproxy) {
            self.client_process(conn)?;
        }
        if eof {
            if let ClientMode::Relay {
                stream_id,
                client_eof,
                ..
            } = &mut conn.mode
            {
                *client_eof = true;
                let stream_id = *stream_id;
                if self.stream_state(stream_id) == Some(StreamState::Established) {
                    let _ = self.stream_close(stream_id);
                }
            } else if matches!(conn.mode, ClientMode::Outproxy)
                && conn
                    .outproxy
                    .as_ref()
                    .is_some_and(|state| state.stage == OutproxyStage::Relay)
            {
                if let Some(state) = conn.outproxy.as_mut() {
                    state.client_eof = true;
                }
                if let Some(upstream) = conn.upstream.as_ref() {
                    let _ = upstream.shutdown(std::net::Shutdown::Write);
                }
            } else {
                return Ok(false);
            }
        }
        match conn.mode {
            ClientMode::Closing if conn.write_empty() => Ok(false),
            _ => Ok(true),
        }
    }

    fn match_sam_accepts(&mut self) {
        if self.stream_accepted.is_empty() {
            return;
        }
        let accepted = std::mem::take(&mut self.stream_accepted);
        let mut remaining = Vec::new();
        for stream_id in accepted {
            let Some((local_destination, remote)) = self.stream_peer(stream_id) else {
                continue;
            };
            let mut matched = None;
            for (&cid, conn) in self.client_conns.iter() {
                if let ClientMode::SamAccept {
                    local_destination: wanted,
                    silent,
                } = &conn.mode
                    && *wanted == local_destination
                {
                    matched = Some((cid, *silent));
                    break;
                }
            }
            if let Some((cid, silent)) = matched
                && let Some(conn) = self.client_conns.get_mut(&cid)
            {
                conn.mode = ClientMode::Pending {
                    open: PendingOpen {
                        protocol: PendingProtocol::Sam,
                        local_destination,
                        target: remote,
                        blinded: None,
                        stream_id: Some(stream_id),
                        lookup_started: true,
                        silent,
                        preload: Vec::new(),
                    },
                    deadline: Instant::now() + CLIENT_OPEN_TIMEOUT,
                };
                continue;
            }
            let forward = self.tcp_forwards.iter().find_map(|(&fid, service)| {
                if service.local_destination != local_destination {
                    return None;
                }
                match service.target {
                    TcpForwardTarget::Local(target) => Some((fid, target, None)),
                    TcpForwardTarget::BobServer { target, quiet } => {
                        Some((fid, target, Some(quiet)))
                    }
                    TcpForwardTarget::Destination { .. } | TcpForwardTarget::BobInbound => None,
                }
            });
            if let Some((fid, target, quiet)) = forward {
                let preamble = match quiet {
                    None | Some(true) => None,
                    Some(false) => {
                        let identity = self
                            .remote_destinations
                            .get(&remote)
                            .map(|info| info.identity.clone())
                            .unwrap_or_else(|| remote.as_bytes().to_vec());
                        encode_b64(&identity)
                            .ok()
                            .map(|text| format!("{text}\n").into_bytes())
                    }
                };
                if self
                    .open_server_forward(
                        fid,
                        stream_id,
                        local_destination,
                        remote,
                        target,
                        preamble.as_deref(),
                    )
                    .is_ok()
                {
                    continue;
                }
                let _ = self.stream_reset(stream_id);
                continue;
            }
            remaining.push(stream_id);
        }
        self.stream_accepted = remaining;
    }

    pub(super) fn client_tick(&mut self) -> Result<(), LiveError> {
        self.match_sam_accepts();
        let ids: Vec<usize> = self.client_conns.keys().copied().collect();
        for id in ids {
            let Some(mut conn) = self.client_conns.remove(&id) else {
                continue;
            };
            let keep = self.client_tick_conn(&mut conn).unwrap_or_default();
            if keep {
                let _ = conn.flush();
            }
            let keep = keep && !(conn.close_after_write && conn.write_empty());
            if keep {
                self.client_conns.insert(id, conn);
            } else {
                self.cleanup_client(&conn);
            }
        }
        Ok(())
    }

    fn client_tick_conn(&mut self, conn: &mut ClientConn) -> Result<bool, LiveError> {
        if conn.close_after_write && conn.write_empty() {
            return Ok(false);
        }
        let mode = std::mem::replace(&mut conn.mode, ClientMode::Closing);
        match mode {
            ClientMode::Pending { mut open, deadline } => {
                if Instant::now() >= deadline {
                    self.fail_pending(conn, &open);
                    return Ok(true);
                }
                if open.stream_id.is_none() {
                    if let Some(blinded) = open.blinded {
                        if let Some(resolved) = self.blinded_destination_resolved(&blinded) {
                            open.target = resolved;
                            open.blinded = None;
                        } else {
                            if !open.lookup_started
                                && self
                                    .lookup_encrypted_leaseset_for(open.local_destination, blinded)
                                    .is_ok()
                            {
                                open.lookup_started = true;
                            }
                            conn.mode = ClientMode::Pending { open, deadline };
                            return Ok(true);
                        }
                    }
                    if !self.remote_destinations.contains_key(&open.target) {
                        if !open.lookup_started {
                            let _ = self.lookup_leaseset(open.target);
                            open.lookup_started = true;
                        }
                        conn.mode = ClientMode::Pending { open, deadline };
                        return Ok(true);
                    }
                    match self.stream_connect(open.local_destination, open.target) {
                        Ok(sid) => open.stream_id = Some(sid),
                        Err(LiveError::NoTunnel) => {
                            conn.mode = ClientMode::Pending { open, deadline };
                            return Ok(true);
                        }
                        Err(_) => {
                            self.fail_pending(conn, &open);
                            return Ok(true);
                        }
                    }
                }
                let sid = open.stream_id.expect("stream id assigned");
                match self.stream_state(sid) {
                    Some(StreamState::Established) => {
                        if let PendingProtocol::HttpRequest(bytes) = &open.protocol
                            && self.stream_write(sid, bytes).is_err()
                        {
                            self.fail_pending(conn, &open);
                            return Ok(true);
                        }
                        match &open.protocol {
                            PendingProtocol::Socks5 => {
                                conn.queue(&socks_proxy::socks5_reply(0))?;
                            }
                            PendingProtocol::Socks4 => {
                                conn.queue(&socks_proxy::socks4_reply(true))?;
                            }
                            PendingProtocol::HttpConnect => {
                                conn.queue(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
                            }
                            PendingProtocol::HttpRequest(_) => {}
                            PendingProtocol::Sam => {
                                if !open.silent {
                                    conn.queue(b"STREAM STATUS RESULT=OK\n")?;
                                }
                            }
                            PendingProtocol::TcpForward | PendingProtocol::BobStream => {}
                        }
                        if !open.preload.is_empty()
                            && self.stream_write(sid, &open.preload).is_err()
                        {
                            self.fail_pending(conn, &open);
                            return Ok(true);
                        }
                        if !conn.read_buf.is_empty() {
                            let buffered = std::mem::take(&mut conn.read_buf);
                            if self.stream_write(sid, &buffered).is_err() {
                                self.fail_pending(conn, &open);
                                return Ok(true);
                            }
                        }
                        conn.mode = ClientMode::Relay {
                            stream_id: sid,
                            local_destination: open.local_destination,
                            remote: open.target,
                            client_eof: false,
                        };
                        Ok(true)
                    }
                    Some(StreamState::Closed) | None => {
                        self.fail_pending(conn, &open);
                        Ok(true)
                    }
                    _ => {
                        conn.mode = ClientMode::Pending { open, deadline };
                        Ok(true)
                    }
                }
            }
            ClientMode::Relay {
                stream_id,
                local_destination,
                remote,
                client_eof,
            } => {
                let data = self.stream_read(stream_id)?;
                if !data.is_empty() {
                    conn.queue(&data)?;
                }
                let state = self.stream_state(stream_id);
                if state == Some(StreamState::Closed) && data.is_empty() && conn.write_empty() {
                    return Ok(false);
                }
                if client_eof
                    && state != Some(StreamState::Established)
                    && data.is_empty()
                    && conn.write_empty()
                {
                    return Ok(false);
                }
                conn.mode = ClientMode::Relay {
                    stream_id,
                    local_destination,
                    remote,
                    client_eof,
                };
                Ok(true)
            }
            ClientMode::Outproxy => {
                let _ = conn.flush_upstream();
                conn.mode = ClientMode::Outproxy;
                Ok(true)
            }
            ClientMode::Closing => Ok(!conn.write_empty()),
            other => {
                conn.mode = other;
                Ok(true)
            }
        }
    }
}
