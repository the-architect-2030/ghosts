//! Bounded local HTTP JSON-RPC/web listener and torrent directory runtime for
//! configured `type=torrents` tunnel sections. Runs directly on the mio poll
//! loop without clearnet proxies or external dependencies.
use super::*;
use crate::control::{TorrentAction, TorrentStatus};
use ghosts_i2p_client::torrent::{AnnounceEvent, TrackerRequest, parse_magnet};
use ghosts_i2p_client::torrent::{MAX_TRACKER_PEERS, PeerMessage, encode_peer_message};
use ghosts_i2p_client::torrent_datagram::{
    DatagramTrackerResponse, encode_datagram_announce_request, encode_datagram_connect_request,
    parse_datagram_tracker_response,
};
use ghosts_i2p_client::torrent_dht::{
    DhtNodeInfo, DhtStore, DhtTorrentPeers, KrpcMessage, KrpcQuery, KrpcResponse,
    MAX_DHT_NODES_IN_PACKET, NodeId, RoutingTable, derive_node_id, load_dht_store, save_dht_store,
    verify_node_id,
};
use ghosts_i2p_client::torrent_extensions::I2pDhtPorts;
use ghosts_i2p_client::torrent_http::{TorrentHttpResponse, TorrentHttpRouter};
use ghosts_i2p_client::torrent_magnet::{MetadataPeer, MetadataPeerEvent};
use ghosts_i2p_client::torrent_peer::{PeerEvent, PeerTransfer};
use ghosts_i2p_client::torrent_rpc::{MAX_RPC_REQUEST, TorrentRpcHandler};
use ghosts_i2p_client::torrent_storage::{
    initialize_torrent_files, load_torrent_directory, read_torrent_piece, save_magnet_file,
    save_torrent_metadata, verify_torrent_files, write_torrent_piece,
};
use ghosts_i2p_client::torrent_tracker::{
    MAX_TRACKER_HEADER_BYTES, MAX_TRACKER_RESPONSE_BYTES, TrackerHttpRequest,
    build_tracker_http_request, parse_tracker_http_response,
};
use ghosts_i2p_core::config::TorrentTunnelSpec;
use ghosts_i2p_core::http::{HttpLimits, Request as HttpParseRequest};

pub(super) const MAX_TORRENT_RPC_CONNECTIONS: usize = 64;
pub(super) const MAX_TORRENT_SERVERS: usize = 128;
pub(super) const MAX_TORRENT_RPC_REQUEST: usize = MAX_RPC_REQUEST + 32 * 1024;
const TORRENT_RPC_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TORRENT_HEADER: usize = 16 * 1024;
const TORRENT_TRACKER_TIMEOUT: Duration = Duration::from_secs(30);
const TORRENT_TRACKER_RETRY: Duration = Duration::from_secs(30);
const MAX_TORRENT_TRACKER_TASKS: usize = 1024;
pub(super) const MAX_TORRENT_DATAGRAMS: usize = 1024;
const TORRENT_TRACKER_TRANSPORT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_UDP_TRACKER_PORT: u16 = 6969;
const MAX_TORRENT_PEER_TASKS: usize = 256;
const MAX_TORRENT_INBOUND_TASKS: usize = 64;
const MAX_TORRENT_MAGNET_TASKS: usize = 128;
const MAX_MAGNET_PEERS_PER_TORRENT: usize = 16;
const TORRENT_PEER_TIMEOUT: Duration = Duration::from_secs(120);
const TORRENT_PEER_RETRY: Duration = Duration::from_secs(30);
const MAX_PEERS_PER_TORRENT: usize = 32;

pub(super) struct TorrentServer {
    key: Option<(IpAddr, u16)>,
    pub(super) listener: Option<TcpListener>,
    router: TorrentHttpRouter,
}

impl TorrentServer {
    fn new(
        key: Option<(IpAddr, u16)>,
        listener: Option<TcpListener>,
        router: TorrentHttpRouter,
    ) -> Self {
        Self {
            key,
            listener,
            router,
        }
    }
    fn key(&self) -> Option<(IpAddr, u16)> {
        self.key
    }
    fn router_mut(&mut self) -> &mut TorrentHttpRouter {
        &mut self.router
    }
}

fn parse_udp_tracker_url(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("udp://")?;
    let rest = rest.split('#').next().unwrap_or("");
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.len() > 512 {
        return None;
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority);
    if host_port.is_empty() {
        return None;
    }
    let (host, port) = if let Some((host, port)) = host_port.rsplit_once(':') {
        if host.is_empty() || port.is_empty() {
            return None;
        }
        let port = port.parse::<u16>().ok()?;
        (host, port)
    } else {
        (host_port, DEFAULT_UDP_TRACKER_PORT)
    };
    if port == 0
        || host.is_empty()
        || host.len() > 255
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return None;
    }
    Some((host.to_owned(), port))
}

fn next_dht_explore_target(runtime: &mut DhtRuntime) -> NodeId {
    runtime.next_token = runtime
        .next_token
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    let mut target = [0u8; 20];
    let mut value = runtime.next_token;
    for chunk in target.chunks_mut(8) {
        let bytes = value.to_le_bytes();
        for (index, byte) in chunk.iter_mut().enumerate() {
            *byte = bytes[index] ^ runtime.node_id[index % 20];
        }
        value = value
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
    }
    target
}

pub(super) struct TorrentConn {
    pub(super) server_index: usize,
    pub(super) stream: TcpStream,
    pub(super) read_buf: Vec<u8>,
    pub(super) write_buf: Vec<u8>,
    pub(super) write_offset: usize,
    pub(super) close_after_write: bool,
    pub(super) created: Instant,
}

pub(super) struct PeerTask {
    tunnel_index: usize,
    info_hash: [u8; 20],
    peer_hash: [u8; 32],
    target: Hash32,
    stream_id: Option<u32>,
    transfer: Option<PeerTransfer>,
    initial_sent: bool,
    deadline: Instant,
    next_attempt: Instant,
}

pub(super) struct TorrentDatagram {
    pub(super) local: Hash32,
    pub(super) remote: Hash32,
    pub(super) from_port: u16,
    pub(super) to_port: u16,
    pub(super) payload: Vec<u8>,
    pub(super) received: Instant,
}

struct DhtTorrentRuntime {
    peers: DhtTorrentPeers,
    next_discovery: Instant,
    announce_tokens: Vec<(Hash32, u16, [u8; 8], Instant)>,
}
impl DhtTorrentRuntime {
    fn new(now: Instant) -> Self {
        Self {
            peers: DhtTorrentPeers::default(),
            next_discovery: now,
            announce_tokens: Vec::new(),
        }
    }
}

enum DhtPendingKind {
    Ping,
    FindNode { target: NodeId },
    GetPeers { info_hash: [u8; 20] },
    AnnouncePeer,
}

struct DhtPendingQuery {
    peer: Hash32,
    port: u16,
    kind: DhtPendingKind,
    expires: Instant,
}

pub(super) struct DhtRuntime {
    node_id: NodeId,
    port: u16,
    table: RoutingTable,
    torrents: BTreeMap<[u8; 20], DhtTorrentRuntime>,
    incoming_tokens: BTreeMap<u64, (Hash32, u16, Instant)>,
    pending: BTreeMap<u64, DhtPendingQuery>,
    next_tx: u64,
    next_token: u64,
    store_path: Option<std::path::PathBuf>,
    last_save: Instant,
    last_tick: Instant,
    next_explore: Instant,
    explore_target: Option<NodeId>,
    explore_queried: BTreeSet<NodeId>,
    explore_attempts: usize,
}

pub(super) struct MagnetPeerTask {
    tunnel_index: usize,
    info_hash: [u8; 20],
    peer_hash: [u8; 32],
    target: Hash32,
    stream_id: Option<u32>,
    session: Option<MetadataPeer>,
    initial_sent: bool,
    deadline: Instant,
    next_attempt: Instant,
}

pub(super) struct InboundPeerTask {
    tunnel_index: usize,
    stream_id: Option<u32>,
    handshake: Vec<u8>,
    transfer: Option<PeerTransfer>,
    info_hash: Option<[u8; 20]>,
    deadline: Instant,
}

pub(super) struct TorrentTunnelInfo {
    pub(super) name: String,
    pub(super) local_destination: Hash32,
    pub(super) torrents_dir: String,
    pub(super) rpc_address: IpAddr,
    pub(super) rpc_port: u16,
    pub(super) dht: bool,
    pub(super) dht_store: Option<std::path::PathBuf>,
    pub(super) server_index: usize,
    pub(super) handler_index: usize,
}

pub(super) struct TrackerTask {
    tunnel_index: usize,
    info_hash: [u8; 20],
    tracker_url: String,
    host: Option<String>,
    pending_request: Option<TrackerHttpRequest>,
    target: Option<Hash32>,
    stream_id: Option<u32>,
    request_sent: bool,
    buffer: Vec<u8>,
    deadline: Instant,
    next_attempt: Instant,
    started_sent: bool,
    udp_port: u16,
    udp_from_port: u16,
    udp_connection: Option<(u64, Instant)>,
    udp_pending: Option<(u32, bool)>,
}

impl LiveNode {
    pub fn torrent_rpc_server_addrs(&self) -> Vec<SocketAddr> {
        self.torrent_servers
            .iter()
            .filter_map(|server| {
                server
                    .listener
                    .as_ref()
                    .and_then(|listener| listener.local_addr().ok())
            })
            .collect()
    }

    pub fn torrent_tunnel_count(&self) -> usize {
        self.torrent_tunnels.len()
    }

    /// Activate parsed `type=torrents` sections: create/load each tunnel's
    /// destination and policy, scan its torrents directory, initialize disk
    /// data/resume state and bind grouped RPC/web listeners.
    pub fn enable_torrent_specs(
        &mut self,
        specs: &[TorrentTunnelSpec],
    ) -> Result<usize, LiveError> {
        let mut applied = 0usize;
        for spec in specs {
            spec.require_runtime_support()
                .map_err(|_| LiveError::Config)?;
            let local_destination = if !spec.keys.is_empty() && !spec.keys.starts_with("transient")
            {
                self.load_destination_key_file(std::path::Path::new(&spec.keys))?
            } else {
                self.create_transient_local_destination()?
            };
            self.set_destination_policy(local_destination, spec.destination_options.clone())?;
            let mut handler = TorrentRpcHandler::new(spec.torrents_dir.clone(), spec.dht);
            for tracker in &spec.trackers {
                handler.add_tracker(tracker);
            }
            let dir = std::path::Path::new(&spec.torrents_dir);
            load_torrent_directory(dir, handler.registry_mut()).map_err(|_| LiveError::Config)?;
            let ids = handler.registry().ids();
            for id in ids {
                if let Some(state) = handler.registry_mut().get_mut(id) {
                    let _ = initialize_torrent_files(dir, state);
                }
            }
            let data_root = self.engine.data_dir().root().to_path_buf();
            let dht_store = if spec.dht {
                if !spec.dht_file.is_empty() {
                    let path = std::path::PathBuf::from(&spec.dht_file);
                    if path
                        .components()
                        .any(|component| matches!(component, std::path::Component::ParentDir))
                    {
                        return Err(LiveError::Config);
                    }
                    Some(if path.is_absolute() {
                        path
                    } else {
                        data_root.join("torrents").join(path)
                    })
                } else if !spec.keys.starts_with("transient") {
                    let name = format!(
                        "{}.dht",
                        b32_destination(local_destination)
                            .unwrap_or_else(|_| hex_bytes(local_destination.as_bytes()))
                    );
                    Some(data_root.join("torrents").join(name))
                } else {
                    None
                }
            } else {
                None
            };
            let auth = spec
                .rpc_auth
                .then_some((spec.rpc_user.as_str(), spec.rpc_pass.as_str()));
            let (server_index, handler_index);
            if spec.rpc_port != 0 {
                let address = SocketAddr::new(spec.rpc_address, spec.rpc_port);
                let key = Some((spec.rpc_address, spec.rpc_port));
                if let Some(existing) = self
                    .torrent_servers
                    .iter()
                    .position(|server| server.key() == key)
                {
                    server_index = existing;
                    handler_index = self.torrent_servers[existing].router.tunnel_count();
                    self.torrent_servers[existing]
                        .router_mut()
                        .add_tunnel(&spec.rpc_path, handler, auth, spec.web)
                        .map_err(|_| LiveError::Config)?;
                } else {
                    if self.torrent_servers.len() >= MAX_TORRENT_SERVERS {
                        return Err(LiveError::Capacity);
                    }
                    let mut listener = TcpListener::bind(address)?;
                    server_index = self.torrent_servers.len();
                    handler_index = 0;
                    let token = Token(TOKEN_TORRENT_LISTENER_BASE + server_index);
                    self.poll
                        .registry()
                        .register(&mut listener, token, Interest::READABLE)?;
                    let web_root = self.engine.data_dir().root().join("torrents").join("web");
                    let mut router = TorrentHttpRouter::new(Some(web_root));
                    router
                        .add_tunnel(&spec.rpc_path, handler, auth, spec.web)
                        .map_err(|_| LiveError::Config)?;
                    self.torrent_servers
                        .push(TorrentServer::new(key, Some(listener), router));
                }
            } else {
                if self.torrent_servers.len() >= MAX_TORRENT_SERVERS {
                    return Err(LiveError::Capacity);
                }
                server_index = self.torrent_servers.len();
                handler_index = 0;
                let web_root = self.engine.data_dir().root().join("torrents").join("web");
                let mut router = TorrentHttpRouter::new(Some(web_root));
                router
                    .add_tunnel(&spec.rpc_path, handler, auth, spec.web)
                    .map_err(|_| LiveError::Config)?;
                self.torrent_servers
                    .push(TorrentServer::new(None, None, router));
            }
            self.torrent_tunnels.push(TorrentTunnelInfo {
                name: spec.name.clone(),
                local_destination,
                torrents_dir: spec.torrents_dir.clone(),
                rpc_address: spec.rpc_address,
                rpc_port: spec.rpc_port,
                dht: spec.dht,
                dht_store,
                server_index,
                handler_index,
            });
            let tunnel_index = self.torrent_tunnels.len() - 1;
            if spec.dht {
                self.init_torrent_dht(tunnel_index);
            }
            applied += 1;
        }
        Ok(applied)
    }

    fn torrent_error_response(status: u16, import_payload: bool) -> Vec<u8> {
        let reason = match status {
            400 => "Bad Request",
            411 => "Length Required",
            413 => "Payload Too Large",
            431 => "Request Header Fields Too Large",
            500 => "Internal Server Error",
            501 => "Not Implemented",
            _ => "Unknown Status",
        };
        let body = if import_payload {
            b"error" as &[u8]
        } else {
            b""
        };
        let mut out = format!(
            "HTTP/1.1 {status} {reason}\r\nServer: i2pd torrents RPC\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }

    pub(super) fn accept_torrent_rpc(&mut self, server_index: usize) -> Result<(), LiveError> {
        let Some(listener) = self
            .torrent_servers
            .get_mut(server_index)
            .and_then(|server| server.listener.take())
        else {
            return Ok(());
        };
        let result = loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if self.torrent_conns.len() >= MAX_TORRENT_RPC_CONNECTIONS {
                        drop(stream);
                        continue;
                    }
                    if let Err(error) = stream.set_nodelay(true) {
                        break Err(error.into());
                    }
                    let id = self.next_torrent_conn_id;
                    self.next_torrent_conn_id = self.next_torrent_conn_id.wrapping_add(1);
                    if id == 0 || TOKEN_TORRENT_CONN_BASE + id >= TOKEN_TORRENT_CONN_BASE + 300_000
                    {
                        self.next_torrent_conn_id = 1;
                        drop(stream);
                        continue;
                    }
                    let token = Token(TOKEN_TORRENT_CONN_BASE + id);
                    if let Err(error) =
                        self.poll
                            .registry()
                            .register(&mut stream, token, Interest::READABLE)
                    {
                        break Err(error.into());
                    }
                    self.torrent_conns.insert(
                        id,
                        TorrentConn {
                            server_index,
                            stream,
                            read_buf: Vec::new(),
                            write_buf: Vec::new(),
                            write_offset: 0,
                            close_after_write: false,
                            created: Instant::now(),
                        },
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break Ok(()),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => break Err(error.into()),
            }
        };
        if let Some(server) = self.torrent_servers.get_mut(server_index) {
            server.listener = Some(listener);
        }
        result
    }

    fn torrent_request_response(
        &mut self,
        server_index: usize,
        request: &HttpParseRequest,
        body: &[u8],
    ) -> TorrentHttpResponse {
        let Some(server) = self.torrent_servers.get_mut(server_index) else {
            return TorrentHttpResponse {
                status: 404,
                headers: Vec::new(),
                body: Vec::new(),
            };
        };
        server.router.handle(request, body)
    }

    pub(super) fn torrent_event(
        &mut self,
        id: usize,
        readable: bool,
        writable: bool,
    ) -> Result<(), LiveError> {
        let Some(mut conn) = self.torrent_conns.remove(&id) else {
            return Ok(());
        };
        if Instant::now().duration_since(conn.created) > TORRENT_RPC_TIMEOUT {
            return Ok(());
        }
        let mut queued = false;
        let mut eof = false;
        if readable {
            let mut buffer = [0u8; 4096];
            loop {
                match conn.stream.read(&mut buffer) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        if conn.read_buf.len() + n > MAX_TORRENT_RPC_REQUEST {
                            conn.write_buf = Self::torrent_error_response(413, true);
                            conn.write_offset = 0;
                            conn.read_buf.clear();
                            conn.close_after_write = true;
                            queued = true;
                            break;
                        }
                        conn.read_buf.extend_from_slice(&buffer[..n]);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Ok(()),
                }
            }
        }
        if !queued && !conn.read_buf.is_empty() {
            let limits = HttpLimits {
                max_header_bytes: MAX_TORRENT_HEADER,
                max_headers: 64,
                max_chunk: 0,
                max_body: 0,
            };
            match HttpParseRequest::parse(&conn.read_buf, &limits) {
                Ok(Some((request, header_len))) => {
                    if request.headers.count("Transfer-Encoding") > 0 {
                        conn.write_buf = Self::torrent_error_response(501, true);
                        conn.write_offset = 0;
                        conn.read_buf.clear();
                        conn.close_after_write = true;
                        queued = true;
                    } else if request.headers.count("Content-Length") > 1 {
                        conn.write_buf = Self::torrent_error_response(400, true);
                        conn.write_offset = 0;
                        conn.read_buf.clear();
                        conn.close_after_write = true;
                        queued = true;
                    } else {
                        let body_len = match request.header("Content-Length") {
                            None => Some(0usize),
                            Some(value) => value
                                .trim()
                                .parse::<usize>()
                                .ok()
                                .filter(|len| *len <= MAX_RPC_REQUEST),
                        };
                        match body_len {
                            Some(body_len) => {
                                let total = header_len.checked_add(body_len);
                                if total.is_some_and(|total| conn.read_buf.len() >= total) {
                                    let total = total.expect("checked");
                                    let body = conn.read_buf[header_len..total].to_vec();
                                    let response = self.torrent_request_response(
                                        conn.server_index,
                                        &request,
                                        &body,
                                    );
                                    conn.write_buf = response.to_http_bytes();
                                    conn.write_offset = 0;
                                    conn.read_buf.clear();
                                    conn.close_after_write = true;
                                    queued = true;
                                }
                            }
                            None => {
                                conn.write_buf = Self::torrent_error_response(413, true);
                                conn.write_offset = 0;
                                conn.read_buf.clear();
                                conn.close_after_write = true;
                                queued = true;
                            }
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    conn.write_buf = Self::torrent_error_response(400, true);
                    conn.write_offset = 0;
                    conn.read_buf.clear();
                    conn.close_after_write = true;
                    queued = true;
                }
            }
        }
        if readable && eof && !queued {
            return Ok(());
        }
        if writable || queued || !conn.write_buf.is_empty() {
            while conn.write_offset < conn.write_buf.len() {
                match conn.stream.write(&conn.write_buf[conn.write_offset..]) {
                    Ok(0) => return Ok(()),
                    Ok(n) => conn.write_offset += n,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Ok(()),
                }
            }
            let pending = conn.write_offset < conn.write_buf.len();
            if !pending && conn.close_after_write {
                return Ok(());
            }
            if pending || conn.close_after_write {
                self.poll.registry().reregister(
                    &mut conn.stream,
                    Token(TOKEN_TORRENT_CONN_BASE + id),
                    if pending {
                        Interest::READABLE | Interest::WRITABLE
                    } else {
                        Interest::READABLE
                    },
                )?;
            }
            if !pending && !conn.close_after_write {
                self.poll.registry().reregister(
                    &mut conn.stream,
                    Token(TOKEN_TORRENT_CONN_BASE + id),
                    Interest::READABLE,
                )?;
            }
        }
        self.torrent_conns.insert(id, conn);
        Ok(())
    }

    pub(super) fn torrent_tick(&mut self) {
        let now = Instant::now();
        let expired: Vec<usize> = self
            .torrent_conns
            .iter()
            .filter_map(|(&id, conn)| {
                (now.duration_since(conn.created) > TORRENT_RPC_TIMEOUT).then_some(id)
            })
            .collect();
        for id in expired {
            self.torrent_conns.remove(&id);
        }
        let pending: Vec<usize> = self
            .torrent_conns
            .iter()
            .filter_map(|(&id, conn)| (!conn.write_buf.is_empty()).then_some(id))
            .collect();
        for id in pending {
            let _ = self.torrent_event(id, false, true);
        }
    }

    fn torrent_peer_id(local_destination: Hash32) -> String {
        let mut id = String::from("-GHS01-");
        let bytes = local_destination.as_bytes();
        for byte in bytes.iter().take(7) {
            id.push_str(&format!("{:02x}", byte & 0x0f));
        }
        id.truncate(20);
        while id.len() < 20 {
            id.push('0');
        }
        id
    }

    fn torrent_handler_mut(&mut self, tunnel_index: usize) -> Option<&mut TorrentRpcHandler> {
        let info = self.torrent_tunnels.get(tunnel_index)?;
        let server_index = info.server_index;
        let handler_index = info.handler_index;
        self.torrent_servers
            .get_mut(server_index)?
            .router
            .handler_mut(handler_index)
    }

    fn torrent_handler(&self, tunnel_index: usize) -> Option<&TorrentRpcHandler> {
        let info = self.torrent_tunnels.get(tunnel_index)?;
        let server_index = info.server_index;
        let handler_index = info.handler_index;
        self.torrent_servers
            .get(server_index)?
            .router
            .handler(handler_index)
    }

    fn sync_tracker_tasks(&mut self) {
        let mut desired: Vec<(usize, [u8; 20], String)> = Vec::new();
        for tunnel_index in 0..self.torrent_tunnels.len() {
            let Some(handler) = self.torrent_handler(tunnel_index) else {
                continue;
            };
            for state in handler
                .registry()
                .entries()
                .into_iter()
                .map(|(_, state)| state)
            {
                if state.status == ghosts_i2p_client::torrent::TorrentStatus::Stopped {
                    continue;
                }
                let mut urls: Vec<String> = state.meta.trackers.clone();
                for tracker in handler.trackers() {
                    if !urls.iter().any(|existing| existing == tracker) {
                        urls.push(tracker.clone());
                    }
                }
                for url in urls {
                    desired.push((tunnel_index, state.meta.info_hash, url));
                }
            }
            for pending in handler
                .registry()
                .pending_entries()
                .into_iter()
                .map(|(_, pending)| pending)
            {
                let mut urls: Vec<String> = pending.trackers.clone();
                for tracker in handler.trackers() {
                    if !urls.iter().any(|existing| existing == tracker) {
                        urls.push(tracker.clone());
                    }
                }
                for url in urls {
                    desired.push((tunnel_index, pending.info_hash, url));
                }
            }
        }
        if desired.len() > MAX_TORRENT_TRACKER_TASKS {
            desired.truncate(MAX_TORRENT_TRACKER_TASKS);
        }
        let mut retained = Vec::new();
        for task in std::mem::take(&mut self.torrent_tracker_tasks) {
            if desired.iter().any(|(tunnel, hash, url)| {
                *tunnel == task.tunnel_index && *hash == task.info_hash && *url == task.tracker_url
            }) {
                retained.push(task);
            } else if let Some(stream_id) = task.stream_id {
                if self.stream_state(stream_id) == Some(StreamState::Established) {
                    let _ = self.stream_close(stream_id);
                }
                self.remove_stream(stream_id);
            }
        }
        self.torrent_tracker_tasks = retained;
        for (tunnel_index, info_hash, url) in desired {
            if self.torrent_tracker_tasks.len() >= MAX_TORRENT_TRACKER_TASKS {
                break;
            }
            if self.torrent_tracker_tasks.iter().any(|task| {
                task.tunnel_index == tunnel_index
                    && task.info_hash == info_hash
                    && task.tracker_url == url
            }) {
                continue;
            }
            let now = Instant::now();
            self.torrent_tracker_tasks.push(TrackerTask {
                tunnel_index,
                info_hash,
                tracker_url: url,
                host: None,
                pending_request: None,
                target: None,
                stream_id: None,
                request_sent: false,
                buffer: Vec::new(),
                deadline: now,
                next_attempt: now,
                started_sent: false,
                udp_port: 0,
                udp_from_port: 0,
                udp_connection: None,
                udp_pending: None,
            });
        }
    }

    fn cleanup_tracker_task(&mut self, task: &mut TrackerTask, retry: Duration) {
        if let Some(stream_id) = task.stream_id.take() {
            if self.stream_state(stream_id) == Some(StreamState::Established) {
                let _ = self.stream_close(stream_id);
            }
            self.remove_stream(stream_id);
        }
        task.request_sent = false;
        task.buffer.clear();
        task.pending_request = None;
        task.udp_pending = None;
        task.target = None;
        task.deadline = Instant::now();
        task.next_attempt = Instant::now() + retry;
    }

    fn next_tracker_transaction(&mut self) -> u32 {
        if self.next_torrent_tracker_tx == 0 || self.next_torrent_tracker_tx == u32::MAX {
            self.next_torrent_tracker_tx = 1;
        } else {
            self.next_torrent_tracker_tx += 1;
        }
        self.next_torrent_tracker_tx
    }

    fn apply_tracker_response(
        &mut self,
        tunnel_index: usize,
        info_hash: [u8; 20],
        response: &ghosts_i2p_client::torrent::TrackerResponse,
    ) {
        if let Some(handler) = self.torrent_handler_mut(tunnel_index)
            && let Some(id) = handler.registry().find_id(&info_hash)
        {
            if let Some(state) = handler.registry_mut().get_mut(id) {
                state.apply_tracker(response);
            } else if let Some(pending) = handler.registry_mut().get_pending_mut(id) {
                pending.apply_tracker(response);
            }
        }
    }

    fn advance_udp_tracker_task(
        &mut self,
        task: &mut TrackerTask,
        now: Instant,
        local_destination: Hash32,
        uploaded: u64,
        downloaded: u64,
        left: u64,
        done: bool,
    ) -> bool {
        if task.host.is_none() {
            let Some((host, port)) = parse_udp_tracker_url(&task.tracker_url) else {
                task.next_attempt = now + TORRENT_TRACKER_RETRY;
                return true;
            };
            task.host = Some(host);
            task.udp_port = port;
            let bytes = local_destination.as_bytes();
            task.udp_from_port = 6000
                + ((u16::from(bytes[0] ^ task.info_hash[0]) * 7 + u16::from(task.info_hash[1]))
                    % 1000);
        }
        if task.udp_pending.is_some() {
            if now >= task.deadline {
                task.udp_pending = None;
                task.target = None;
                task.deadline = now;
                task.next_attempt = now + TORRENT_TRACKER_RETRY;
            }
            return true;
        }
        if now < task.next_attempt {
            return true;
        }
        if task.target.is_none() {
            let host = task.host.clone().unwrap_or_default();
            task.target = self.resolve_endpoint_destination(&host);
            if task.target.is_none() {
                task.next_attempt = now + TORRENT_TRACKER_RETRY;
                return true;
            }
            task.deadline = now + TORRENT_TRACKER_TIMEOUT;
        }
        let target = task.target.expect("tracker target");
        if !self.remote_destinations.contains_key(&target) {
            let _ = self.lookup_leaseset_for(local_destination, target);
            if now >= task.deadline {
                self.cleanup_tracker_task(task, TORRENT_TRACKER_RETRY);
            }
            return true;
        }
        let transaction = self.next_tracker_transaction();
        let connection = task
            .udp_connection
            .and_then(|(id, expires)| (expires > now).then_some(id));
        let (packet, is_connect) = if let Some(connection_id) = connection {
            let event = if task.started_sent {
                AnnounceEvent::None
            } else {
                AnnounceEvent::Started
            };
            let peer_id = Self::torrent_peer_id_bytes(local_destination);
            (
                encode_datagram_announce_request(
                    connection_id,
                    transaction,
                    task.info_hash,
                    peer_id,
                    downloaded,
                    left,
                    uploaded,
                    event,
                    if done { 0 } else { 25 },
                    task.udp_from_port,
                )
                .to_vec(),
                false,
            )
        } else {
            (encode_datagram_connect_request(transaction).to_vec(), true)
        };
        if self
            .send_sam_datagram(
                local_destination,
                target,
                ghosts_i2p_client::sam::Style::Datagram(3),
                &packet,
                task.udp_from_port,
                task.udp_port,
            )
            .is_err()
        {
            task.next_attempt = now + TORRENT_TRACKER_RETRY;
            return true;
        }
        task.udp_pending = Some((transaction, is_connect));
        task.deadline = now + TORRENT_TRACKER_TRANSPORT_TIMEOUT;
        task.next_attempt = task.deadline;
        true
    }

    fn process_torrent_datagrams(&mut self) {
        let datagrams = std::mem::take(&mut self.torrent_datagrams);
        for datagram in datagrams {
            if datagram.received.elapsed() > Duration::from_secs(30) {
                continue;
            }
            let _ = (datagram.from_port, datagram.to_port);
            let Some(tunnel_index) = self
                .torrent_tunnels
                .iter()
                .position(|tunnel| tunnel.local_destination == datagram.local)
            else {
                continue;
            };
            let mut handled = false;
            if let Ok(response) = parse_datagram_tracker_response(&datagram.payload) {
                let transaction = response.transaction_id();
                if let Some(task_index) = self.torrent_tracker_tasks.iter().position(|task| {
                    task.tunnel_index == tunnel_index
                        && task.target == Some(datagram.remote)
                        && task
                            .udp_pending
                            .is_some_and(|(pending, _)| pending == transaction)
                }) {
                    let is_connect = self.torrent_tracker_tasks[task_index]
                        .udp_pending
                        .is_some_and(|(_, connect)| connect);
                    let now = Instant::now();
                    match (is_connect, response) {
                        (
                            true,
                            DatagramTrackerResponse::Connect {
                                connection_id,
                                lifetime_seconds,
                                ..
                            },
                        ) => {
                            let seconds = u64::from(lifetime_seconds.unwrap_or(60).max(60));
                            let task = &mut self.torrent_tracker_tasks[task_index];
                            task.udp_connection =
                                Some((connection_id, now + Duration::from_secs(seconds)));
                            task.udp_pending = None;
                            task.target = Some(datagram.remote);
                            task.deadline = now + TORRENT_TRACKER_TIMEOUT;
                            task.next_attempt = now;
                            handled = true;
                        }
                        (false, DatagramTrackerResponse::Announce { response, .. }) => {
                            let info_hash = self.torrent_tracker_tasks[task_index].info_hash;
                            let interval = Duration::from_millis(response.interval_ms.max(15_000));
                            let task = &mut self.torrent_tracker_tasks[task_index];
                            task.udp_pending = None;
                            task.started_sent = true;
                            task.target = Some(datagram.remote);
                            task.next_attempt = now + interval;
                            task.deadline = now;
                            self.apply_tracker_response(tunnel_index, info_hash, &response);
                            handled = true;
                        }
                        (_, DatagramTrackerResponse::Error { .. }) => {
                            let task = &mut self.torrent_tracker_tasks[task_index];
                            task.udp_pending = None;
                            task.target = None;
                            task.deadline = now;
                            task.next_attempt = now + TORRENT_TRACKER_RETRY;
                            handled = true;
                        }
                        _ => {}
                    }
                }
            }
            if !handled {
                self.handle_dht_datagram(tunnel_index, &datagram);
            }
        }
    }

    fn finish_tracker_stream(&mut self, stream_id: u32) {
        if self.stream_state(stream_id) == Some(StreamState::Established) {
            let _ = self.stream_close(stream_id);
        }
        self.remove_stream(stream_id);
    }

    fn advance_tracker_task(&mut self, task: &mut TrackerTask) -> bool {
        let now = Instant::now();
        let Some(local_destination) = self
            .torrent_tunnels
            .get(task.tunnel_index)
            .map(|tunnel| tunnel.local_destination)
        else {
            return false;
        };
        let Some(handler) = self.torrent_handler(task.tunnel_index) else {
            return false;
        };
        let Some(id) = handler.registry().find_id(&task.info_hash) else {
            return false;
        };
        let (uploaded, downloaded, left, done) =
            if let Some(torrent_state) = handler.registry().get(id) {
                if torrent_state.status == ghosts_i2p_client::torrent::TorrentStatus::Stopped {
                    return true;
                }
                let uploaded = torrent_state.uploaded;
                let downloaded = torrent_state.downloaded;
                let left = torrent_state
                    .meta
                    .total_length
                    .saturating_sub(torrent_state.downloaded);
                (uploaded, downloaded, left, torrent_state.is_complete())
            } else if handler.registry().get_pending(id).is_some() {
                (0, 0, 1, false)
            } else {
                return false;
            };
        if task.tracker_url.starts_with("udp://") {
            return self.advance_udp_tracker_task(
                task,
                now,
                local_destination,
                uploaded,
                downloaded,
                left,
                done,
            );
        }
        if task.stream_id.is_none() {
            if now < task.next_attempt {
                return true;
            }
            if task.host.is_none() {
                let peer_id = Self::torrent_peer_id(local_destination);
                let request = TrackerRequest {
                    info_hash: task.info_hash,
                    peer_id: &peer_id,
                    uploaded,
                    downloaded,
                    left,
                    event: if task.started_sent {
                        AnnounceEvent::None
                    } else {
                        AnnounceEvent::Started
                    },
                    ip: None,
                    port: 6881,
                    num_want: Some(if done { 0 } else { 25 }),
                };
                match build_tracker_http_request(&task.tracker_url, &request) {
                    Ok(request) => {
                        task.host = Some(request.host.clone());
                        task.pending_request = Some(request);
                    }
                    Err(_) => {
                        task.next_attempt = now + TORRENT_TRACKER_RETRY;
                        return true;
                    }
                }
            }
            if task.target.is_none() {
                let host = task.host.clone().unwrap_or_default();
                task.target = self.resolve_endpoint_destination(&host);
                if task.target.is_none() {
                    task.next_attempt = now + TORRENT_TRACKER_RETRY;
                    return true;
                }
                task.deadline = now + TORRENT_TRACKER_TIMEOUT;
            }
            let target = task.target.expect("tracker target");
            if !self.remote_destinations.contains_key(&target) {
                let _ = self.lookup_leaseset_for(local_destination, target);
                if now >= task.deadline {
                    self.cleanup_tracker_task(task, TORRENT_TRACKER_RETRY);
                    return true;
                }
                return true;
            }
            match self.stream_connect(local_destination, target) {
                Ok(stream_id) => task.stream_id = Some(stream_id),
                Err(LiveError::NoTunnel) => {
                    if now >= task.deadline {
                        self.cleanup_tracker_task(task, TORRENT_TRACKER_RETRY);
                    }
                    return true;
                }
                Err(_) => {
                    self.cleanup_tracker_task(task, TORRENT_TRACKER_RETRY);
                    return true;
                }
            }
        }
        let stream_id = task.stream_id.expect("tracker stream");
        let state = self.stream_state(stream_id);
        if state == Some(StreamState::Established)
            && !task.request_sent
            && let Some(request) = &task.pending_request
        {
            if self.stream_write(stream_id, &request.raw).is_err() {
                self.cleanup_tracker_task(task, TORRENT_TRACKER_RETRY);
                return true;
            }
            task.request_sent = true;
        }
        let data = self.stream_read(stream_id).unwrap_or_default();
        if !data.is_empty() {
            if task.buffer.len().saturating_add(data.len())
                > MAX_TRACKER_RESPONSE_BYTES + MAX_TRACKER_HEADER_BYTES
            {
                self.cleanup_tracker_task(task, TORRENT_TRACKER_RETRY);
                return true;
            }
            task.buffer.extend_from_slice(&data);
        }
        let closed = self.stream_state(stream_id) != Some(StreamState::Established);
        if task.request_sent || !task.buffer.is_empty() {
            match parse_tracker_http_response(&task.buffer, closed) {
                Ok(Some(response)) => {
                    if let Some(handler) = self.torrent_handler_mut(task.tunnel_index) {
                        if let Some(state) = handler.registry_mut().get_mut(id) {
                            state.apply_tracker(&response);
                        } else if let Some(pending) = handler.registry_mut().get_pending_mut(id) {
                            pending.apply_tracker(&response);
                        }
                    }
                    let interval = Duration::from_millis(response.interval_ms.max(15_000));
                    if let Some(stream_id) = task.stream_id.take() {
                        self.finish_tracker_stream(stream_id);
                    }
                    task.request_sent = false;
                    task.buffer.clear();
                    task.pending_request = None;
                    task.target = None;
                    task.host = None;
                    task.started_sent = true;
                    task.next_attempt = Instant::now() + interval;
                }
                Ok(None) => {
                    if closed || now >= task.deadline {
                        self.cleanup_tracker_task(task, TORRENT_TRACKER_RETRY);
                    }
                }
                Err(_) => self.cleanup_tracker_task(task, TORRENT_TRACKER_RETRY),
            }
        } else if closed || now >= task.deadline {
            self.cleanup_tracker_task(task, TORRENT_TRACKER_RETRY);
        }
        true
    }

    pub fn torrent_tracker_task_count(&self) -> usize {
        self.torrent_tracker_tasks.len()
    }

    pub fn torrent_peer_task_count(&self) -> usize {
        self.torrent_peer_tasks.len()
    }

    fn torrent_peer_id_bytes(local_destination: Hash32) -> [u8; 20] {
        let text = Self::torrent_peer_id(local_destination);
        let mut out = [0u8; 20];
        let bytes = text.as_bytes();
        let len = bytes.len().min(20);
        out[..len].copy_from_slice(&bytes[..len]);
        out
    }

    fn sync_peer_tasks(&mut self) {
        let mut desired: Vec<(usize, [u8; 20], [u8; 32])> = Vec::new();
        for tunnel_index in 0..self.torrent_tunnels.len() {
            let local_destination = self.torrent_tunnels[tunnel_index].local_destination;
            let Some(handler) = self.torrent_handler(tunnel_index) else {
                continue;
            };
            for state in handler
                .registry()
                .entries()
                .into_iter()
                .map(|(_, state)| state)
            {
                if state.status == ghosts_i2p_client::torrent::TorrentStatus::Stopped
                    || state.is_complete()
                {
                    continue;
                }
                let mut count = 0usize;
                for peer in &state.peers {
                    // Compact IPv4 peers are encoded with zero-tail placeholder
                    // bytes and are not usable destinations on I2P.
                    if peer[6..].iter().all(|byte| *byte == 0) {
                        continue;
                    }
                    let target = Hash32::from_bytes(*peer);
                    if target == local_destination
                        || desired.iter().any(|(tunnel, hash, existing)| {
                            *tunnel == tunnel_index
                                && *hash == state.meta.info_hash
                                && existing == peer
                        })
                    {
                        continue;
                    }
                    desired.push((tunnel_index, state.meta.info_hash, *peer));
                    count += 1;
                    if count >= MAX_PEERS_PER_TORRENT {
                        break;
                    }
                }
            }
        }
        if desired.len() > MAX_TORRENT_PEER_TASKS {
            desired.truncate(MAX_TORRENT_PEER_TASKS);
        }
        let mut retained = Vec::new();
        for task in std::mem::take(&mut self.torrent_peer_tasks) {
            if desired.iter().any(|(tunnel, hash, peer)| {
                *tunnel == task.tunnel_index && *hash == task.info_hash && *peer == task.peer_hash
            }) {
                retained.push(task);
            } else if let Some(stream_id) = task.stream_id {
                if self.stream_state(stream_id) == Some(StreamState::Established) {
                    let _ = self.stream_close(stream_id);
                }
                self.remove_stream(stream_id);
            }
        }
        self.torrent_peer_tasks = retained;
        for (tunnel_index, info_hash, peer_hash) in desired {
            if self.torrent_peer_tasks.len() >= MAX_TORRENT_PEER_TASKS {
                break;
            }
            if self.torrent_peer_tasks.iter().any(|task| {
                task.tunnel_index == tunnel_index
                    && task.info_hash == info_hash
                    && task.peer_hash == peer_hash
            }) {
                continue;
            }
            let now = Instant::now();
            self.torrent_peer_tasks.push(PeerTask {
                tunnel_index,
                info_hash,
                peer_hash,
                target: Hash32::from_bytes(peer_hash),
                stream_id: None,
                transfer: None,
                initial_sent: false,
                deadline: now,
                next_attempt: now,
            });
        }
    }

    fn cleanup_peer_task(&mut self, task: &mut PeerTask, retry: Duration) {
        if let Some(stream_id) = task.stream_id.take() {
            if self.stream_state(stream_id) == Some(StreamState::Established) {
                let _ = self.stream_close(stream_id);
            }
            self.remove_stream(stream_id);
        }
        task.transfer = None;
        task.initial_sent = false;
        task.deadline = Instant::now();
        task.next_attempt = Instant::now() + retry;
    }

    fn advance_peer_task(&mut self, task: &mut PeerTask) -> bool {
        let now = Instant::now();
        let Some(local_destination) = self
            .torrent_tunnels
            .get(task.tunnel_index)
            .map(|tunnel| tunnel.local_destination)
        else {
            return false;
        };
        let Some(handler) = self.torrent_handler(task.tunnel_index) else {
            return false;
        };
        let Some(id) = handler.registry().find_id(&task.info_hash) else {
            return false;
        };
        let Some(state) = handler.registry().get(id) else {
            return false;
        };
        if state.is_complete() || state.status == ghosts_i2p_client::torrent::TorrentStatus::Stopped
        {
            return false;
        }
        if task.transfer.is_none() {
            let dht = self.torrent_tunnels[task.tunnel_index].dht;
            let known_peers: Vec<[u8; 32]> = state.peers.iter().take(16).copied().collect();
            match PeerTransfer::new(
                &state.meta,
                Self::torrent_peer_id_bytes(local_destination),
                state.bitfield.clone(),
            ) {
                Ok(mut transfer) => {
                    transfer.set_dht_enabled(dht);
                    if dht {
                        let port = 6881 + (u16::from(local_destination.as_bytes()[0]) % 1000);
                        transfer.set_dht_ports(Some(I2pDhtPorts {
                            port,
                            rport: Some(port + 1),
                        }));
                    }
                    transfer.set_known_pex_peers(&known_peers);
                    task.transfer = Some(transfer);
                }
                Err(_) => return false,
            }
        }
        if task.stream_id.is_none() {
            if now < task.next_attempt {
                return true;
            }
            if task.deadline <= now {
                task.deadline = now + TORRENT_PEER_TIMEOUT;
            }
            if !self.remote_destinations.contains_key(&task.target) {
                let _ = self.lookup_leaseset_for(local_destination, task.target);
                if now >= task.deadline {
                    self.cleanup_peer_task(task, TORRENT_PEER_RETRY);
                }
                return true;
            }
            match self.stream_connect(local_destination, task.target) {
                Ok(stream_id) => task.stream_id = Some(stream_id),
                Err(LiveError::NoTunnel) => {
                    if now >= task.deadline {
                        self.cleanup_peer_task(task, TORRENT_PEER_RETRY);
                    }
                    return true;
                }
                Err(_) => {
                    self.cleanup_peer_task(task, TORRENT_PEER_RETRY);
                    return true;
                }
            }
        }
        let stream_id = task.stream_id.expect("peer stream");
        let stream_state = self.stream_state(stream_id);
        if stream_state == Some(StreamState::Established) && !task.initial_sent {
            let messages = match task.transfer.as_mut().map(PeerTransfer::queue_initial) {
                Some(Ok(messages)) => messages,
                _ => {
                    self.cleanup_peer_task(task, TORRENT_PEER_RETRY);
                    return true;
                }
            };
            for message in messages {
                if self.stream_write(stream_id, &message).is_err() {
                    self.cleanup_peer_task(task, TORRENT_PEER_RETRY);
                    return true;
                }
            }
            task.initial_sent = true;
            task.deadline = Instant::now() + TORRENT_PEER_TIMEOUT;
        }
        let torrents_dir = self.torrent_tunnels[task.tunnel_index].torrents_dir.clone();
        let data = self.stream_read(stream_id).unwrap_or_default();
        if !data.is_empty() {
            let batch = match task
                .transfer
                .as_mut()
                .map(|transfer| transfer.receive(&data))
            {
                Some(Ok(batch)) => batch,
                _ => {
                    self.cleanup_peer_task(task, TORRENT_PEER_RETRY);
                    return true;
                }
            };
            if self
                .process_peer_batch(
                    task.tunnel_index,
                    task.info_hash,
                    stream_id,
                    batch,
                    &torrents_dir,
                )
                .is_err()
            {
                self.cleanup_peer_task(task, TORRENT_PEER_RETRY);
                return true;
            }
            if let Some(handler) = self.torrent_handler(task.tunnel_index)
                && let Some(state) = handler.registry().get(id)
                && state.is_complete()
            {
                self.cleanup_peer_task(task, Duration::ZERO);
                return false;
            }
        }
        let closed = self.stream_state(stream_id) != Some(StreamState::Established);
        if closed || now >= task.deadline {
            self.cleanup_peer_task(task, TORRENT_PEER_RETRY);
        }
        true
    }

    fn queue_dht_ping(&mut self, tunnel_index: usize, peer: Hash32, port: u16) {
        let Some(local_destination) = self
            .torrent_tunnels
            .get(tunnel_index)
            .map(|tunnel| tunnel.local_destination)
        else {
            return;
        };
        let Some(mut runtime) = self.torrent_dht.remove(&tunnel_index) else {
            return;
        };
        if port == 0 || runtime.pending.len() >= 64 {
            self.torrent_dht.insert(tunnel_index, runtime);
            return;
        }
        let now = Instant::now();
        runtime.next_tx = runtime.next_tx.wrapping_add(1).max(1);
        let transaction = runtime.next_tx;
        let from_port = runtime.port;
        let encoded = (KrpcMessage::Query {
            transaction: transaction.to_be_bytes().to_vec(),
            query: KrpcQuery::Ping {
                id: runtime.node_id,
            },
        })
        .encode();
        self.torrent_dht.insert(tunnel_index, runtime);
        if let Ok(encoded) = encoded {
            if let Some(runtime) = self.torrent_dht.get_mut(&tunnel_index) {
                runtime.pending.insert(
                    transaction,
                    DhtPendingQuery {
                        peer,
                        port,
                        kind: DhtPendingKind::Ping,
                        expires: now + Duration::from_secs(25),
                    },
                );
            }
            let _ = self.send_sam_datagram(
                local_destination,
                peer,
                ghosts_i2p_client::sam::Style::Datagram(3),
                &encoded,
                from_port,
                port,
            );
        }
    }

    fn process_peer_batch(
        &mut self,
        tunnel_index: usize,
        info_hash: [u8; 20],
        stream_id: u32,
        batch: ghosts_i2p_client::torrent_peer::PeerBatch,
        torrents_dir: &str,
    ) -> Result<(), ()> {
        let mut outgoing = batch.outgoing;
        let remote_peer = self.stream_peer(stream_id).map(|(_, remote)| remote);
        let mut dht_ports = Vec::new();
        if let Some(handler) = self.torrent_handler_mut(tunnel_index) {
            let Some(id) = handler.registry().find_id(&info_hash) else {
                return Err(());
            };
            let Some(state) = handler.registry_mut().get_mut(id) else {
                return Err(());
            };
            for event in batch.events {
                match event {
                    PeerEvent::PieceVerified { index, data } => {
                        write_torrent_piece(
                            std::path::Path::new(torrents_dir),
                            state,
                            index as usize,
                            &data,
                        )
                        .map_err(|_| ())?;
                    }
                    PeerEvent::BlockRequested(block) => {
                        let response = if state.has_piece(block.index as usize) {
                            read_torrent_piece(
                                std::path::Path::new(torrents_dir),
                                state,
                                block.index as usize,
                            )
                            .ok()
                            .and_then(|piece| {
                                let start = block.begin as usize;
                                let end = start.checked_add(block.length as usize)?;
                                let bytes = piece.get(start..end)?.to_vec();
                                encode_peer_message(&PeerMessage::Piece {
                                    index: block.index,
                                    begin: block.begin,
                                    block: bytes,
                                })
                                .ok()
                            })
                        } else {
                            None
                        };
                        let message = response.unwrap_or_else(|| {
                            encode_peer_message(&PeerMessage::RejectRequest(block))
                                .unwrap_or_default()
                        });
                        if !message.is_empty() {
                            outgoing.push(message);
                        }
                    }
                    PeerEvent::Pex(peers) => {
                        for peer in peers {
                            if !state.peers.contains(&peer) && state.peers.len() < MAX_TRACKER_PEERS
                            {
                                state.peers.push(peer);
                            }
                        }
                    }
                    PeerEvent::DhtPorts(ports) => {
                        dht_ports.push(ports.port);
                    }
                    PeerEvent::PieceRejected { .. } => return Err(()),
                    _ => {}
                }
            }
        } else {
            return Err(());
        }
        for message in outgoing {
            self.stream_write(stream_id, &message).map_err(|_| ())?;
        }
        if let Some(remote_peer) = remote_peer {
            for port in dht_ports {
                self.queue_dht_ping(tunnel_index, remote_peer, port);
            }
        }
        Ok(())
    }

    fn accept_torrent_streams(&mut self) {
        if self.stream_accepted.is_empty() {
            return;
        }
        let accepted = std::mem::take(&mut self.stream_accepted);
        let mut unmatched = Vec::new();
        for stream_id in accepted {
            let Some((local_destination, _remote)) = self.stream_peer(stream_id) else {
                continue;
            };
            let Some(tunnel_index) = self
                .torrent_tunnels
                .iter()
                .position(|tunnel| tunnel.local_destination == local_destination)
            else {
                unmatched.push(stream_id);
                continue;
            };
            if self.torrent_inbound_tasks.len() >= MAX_TORRENT_INBOUND_TASKS {
                let _ = self.stream_reset(stream_id);
                self.remove_stream(stream_id);
                continue;
            }
            self.torrent_inbound_tasks.push(InboundPeerTask {
                tunnel_index,
                stream_id: Some(stream_id),
                handshake: Vec::new(),
                transfer: None,
                info_hash: None,
                deadline: Instant::now() + TORRENT_PEER_TIMEOUT,
            });
        }
        self.stream_accepted = unmatched;
    }

    fn cleanup_inbound_task(&mut self, task: &mut InboundPeerTask) {
        if let Some(stream_id) = task.stream_id.take() {
            if self.stream_state(stream_id) == Some(StreamState::Established) {
                let _ = self.stream_close(stream_id);
            }
            self.remove_stream(stream_id);
        }
        task.transfer = None;
        task.handshake.clear();
    }

    fn advance_inbound_task(&mut self, task: &mut InboundPeerTask) -> bool {
        let now = Instant::now();
        let Some(stream_id) = task.stream_id else {
            return false;
        };
        let state = self.stream_state(stream_id);
        let data = self.stream_read(stream_id).unwrap_or_default();
        let torrents_dir = self.torrent_tunnels[task.tunnel_index].torrents_dir.clone();
        let local_destination = self.torrent_tunnels[task.tunnel_index].local_destination;
        if task.transfer.is_none() {
            if task.handshake.len().saturating_add(data.len())
                > ghosts_i2p_client::torrent::HANDSHAKE_LENGTH + 64 * 1024
            {
                self.cleanup_inbound_task(task);
                return false;
            }
            task.handshake.extend_from_slice(&data);
            if task.handshake.len() < ghosts_i2p_client::torrent::HANDSHAKE_LENGTH {
                if state == Some(StreamState::Closed) || now >= task.deadline {
                    self.cleanup_inbound_task(task);
                    return false;
                }
                return true;
            }
            let handshake = match ghosts_i2p_client::torrent::PeerHandshake::decode(
                &task.handshake[..ghosts_i2p_client::torrent::HANDSHAKE_LENGTH],
            ) {
                Ok(handshake) => handshake,
                Err(_) => {
                    let _ = self.stream_reset(stream_id);
                    self.cleanup_inbound_task(task);
                    return false;
                }
            };
            let info_hash = handshake.info_hash;
            let meta_and_bits = self.torrent_handler(task.tunnel_index).and_then(|handler| {
                handler
                    .registry()
                    .entries()
                    .into_iter()
                    .find_map(|(_, torrent)| {
                        (torrent.meta.info_hash == info_hash
                            && torrent.status != ghosts_i2p_client::torrent::TorrentStatus::Stopped)
                            .then(|| {
                                (
                                    torrent.meta.clone(),
                                    torrent.bitfield.clone(),
                                    torrent.peers.iter().take(16).copied().collect::<Vec<_>>(),
                                )
                            })
                    })
            });
            let Some((meta, bits, known_peers)) = meta_and_bits else {
                let _ = self.stream_reset(stream_id);
                self.cleanup_inbound_task(task);
                return false;
            };
            let mut transfer = match PeerTransfer::new(
                &meta,
                Self::torrent_peer_id_bytes(local_destination),
                bits,
            ) {
                Ok(mut transfer) => {
                    let dht = self.torrent_tunnels[task.tunnel_index].dht;
                    transfer.set_dht_enabled(dht);
                    if dht {
                        let port = 6881 + (u16::from(local_destination.as_bytes()[0]) % 1000);
                        transfer.set_dht_ports(Some(I2pDhtPorts {
                            port,
                            rport: Some(port + 1),
                        }));
                    }
                    transfer.set_known_pex_peers(&known_peers);
                    transfer
                }
                Err(_) => {
                    self.cleanup_inbound_task(task);
                    return false;
                }
            };
            let initial = match transfer.queue_initial() {
                Ok(messages) => messages,
                Err(_) => {
                    self.cleanup_inbound_task(task);
                    return false;
                }
            };
            for message in initial {
                if self.stream_write(stream_id, &message).is_err() {
                    self.cleanup_inbound_task(task);
                    return false;
                }
            }
            let batch = match transfer.receive(&task.handshake) {
                Ok(batch) => batch,
                Err(_) => {
                    self.cleanup_inbound_task(task);
                    return false;
                }
            };
            task.handshake.clear();
            task.info_hash = Some(info_hash);
            task.transfer = Some(transfer);
            if self
                .process_peer_batch(
                    task.tunnel_index,
                    info_hash,
                    stream_id,
                    batch,
                    &torrents_dir,
                )
                .is_err()
            {
                self.cleanup_inbound_task(task);
                return false;
            }
            let closed = self.stream_state(stream_id) != Some(StreamState::Established);
            if closed {
                self.cleanup_inbound_task(task);
                return false;
            }
            return true;
        }
        if !data.is_empty()
            && let Some(info_hash) = task.info_hash
        {
            let batch = match task
                .transfer
                .as_mut()
                .map(|transfer| transfer.receive(&data))
            {
                Some(Ok(batch)) => batch,
                _ => {
                    self.cleanup_inbound_task(task);
                    return false;
                }
            };
            if self
                .process_peer_batch(
                    task.tunnel_index,
                    info_hash,
                    stream_id,
                    batch,
                    &torrents_dir,
                )
                .is_err()
            {
                self.cleanup_inbound_task(task);
                return false;
            }
        }
        let closed = self.stream_state(stream_id) != Some(StreamState::Established);
        if closed || now >= task.deadline {
            self.cleanup_inbound_task(task);
            return false;
        }
        task.deadline = now + TORRENT_PEER_TIMEOUT;
        true
    }

    fn process_inbound_tasks(&mut self) {
        let tasks = std::mem::take(&mut self.torrent_inbound_tasks);
        for mut task in tasks {
            if self.advance_inbound_task(&mut task) {
                self.torrent_inbound_tasks.push(task);
            }
        }
    }

    fn process_peer_tasks(&mut self) {
        let tasks = std::mem::take(&mut self.torrent_peer_tasks);
        for mut task in tasks {
            if self.advance_peer_task(&mut task) {
                self.torrent_peer_tasks.push(task);
            }
        }
    }

    pub(super) fn torrent_network_tick(&mut self) {
        if self.torrent_tunnels.is_empty() {
            return;
        }
        self.process_torrent_datagrams();
        self.torrent_dht_tick();
        self.sync_tracker_tasks();
        let tasks = std::mem::take(&mut self.torrent_tracker_tasks);
        for mut task in tasks {
            if self.advance_tracker_task(&mut task) {
                self.torrent_tracker_tasks.push(task);
            }
        }
        self.sync_peer_tasks();
        self.process_peer_tasks();
        self.sync_magnet_tasks();
        self.process_magnet_tasks();
        self.accept_torrent_streams();
        self.process_inbound_tasks();
    }

    pub fn torrent_magnet_task_count(&self) -> usize {
        self.torrent_magnet_tasks.len()
    }

    fn sync_magnet_tasks(&mut self) {
        let mut desired: Vec<(usize, [u8; 20], [u8; 32])> = Vec::new();
        for tunnel_index in 0..self.torrent_tunnels.len() {
            let local_destination = self.torrent_tunnels[tunnel_index].local_destination;
            let Some(handler) = self.torrent_handler(tunnel_index) else {
                continue;
            };
            for pending in handler
                .registry()
                .pending_entries()
                .into_iter()
                .map(|(_, pending)| pending)
            {
                let mut count = 0usize;
                for peer in &pending.peers {
                    if peer[6..].iter().all(|byte| *byte == 0) {
                        continue;
                    }
                    let target = Hash32::from_bytes(*peer);
                    if target == local_destination
                        || desired.iter().any(|(tunnel, hash, existing)| {
                            *tunnel == tunnel_index
                                && *hash == pending.info_hash
                                && existing == peer
                        })
                    {
                        continue;
                    }
                    desired.push((tunnel_index, pending.info_hash, *peer));
                    count += 1;
                    if count >= MAX_MAGNET_PEERS_PER_TORRENT {
                        break;
                    }
                }
            }
        }
        if desired.len() > MAX_TORRENT_MAGNET_TASKS {
            desired.truncate(MAX_TORRENT_MAGNET_TASKS);
        }
        let mut retained = Vec::new();
        for task in std::mem::take(&mut self.torrent_magnet_tasks) {
            if desired.iter().any(|(tunnel, hash, peer)| {
                *tunnel == task.tunnel_index && *hash == task.info_hash && *peer == task.peer_hash
            }) {
                retained.push(task);
            } else if let Some(stream_id) = task.stream_id {
                if self.stream_state(stream_id) == Some(StreamState::Established) {
                    let _ = self.stream_close(stream_id);
                }
                self.remove_stream(stream_id);
            }
        }
        self.torrent_magnet_tasks = retained;
        for (tunnel_index, info_hash, peer_hash) in desired {
            if self.torrent_magnet_tasks.len() >= MAX_TORRENT_MAGNET_TASKS {
                break;
            }
            if self.torrent_magnet_tasks.iter().any(|task| {
                task.tunnel_index == tunnel_index
                    && task.info_hash == info_hash
                    && task.peer_hash == peer_hash
            }) {
                continue;
            }
            let now = Instant::now();
            self.torrent_magnet_tasks.push(MagnetPeerTask {
                tunnel_index,
                info_hash,
                peer_hash,
                target: Hash32::from_bytes(peer_hash),
                stream_id: None,
                session: None,
                initial_sent: false,
                deadline: now,
                next_attempt: now,
            });
        }
    }

    fn cleanup_magnet_task(&mut self, task: &mut MagnetPeerTask, retry: Duration) {
        if let Some(stream_id) = task.stream_id.take() {
            if self.stream_state(stream_id) == Some(StreamState::Established) {
                let _ = self.stream_close(stream_id);
            }
            self.remove_stream(stream_id);
        }
        task.session = None;
        task.initial_sent = false;
        task.deadline = Instant::now();
        task.next_attempt = Instant::now() + retry;
    }

    fn advance_magnet_task(&mut self, task: &mut MagnetPeerTask) -> bool {
        let now = Instant::now();
        let Some(local_destination) = self
            .torrent_tunnels
            .get(task.tunnel_index)
            .map(|tunnel| tunnel.local_destination)
        else {
            return false;
        };
        let dht = self.torrent_tunnels[task.tunnel_index].dht;
        let torrents_dir = self.torrent_tunnels[task.tunnel_index].torrents_dir.clone();
        let Some(handler) = self.torrent_handler(task.tunnel_index) else {
            return false;
        };
        let Some(id) = handler.registry().find_id(&task.info_hash) else {
            return false;
        };
        if handler.registry().get_pending(id).is_none() {
            return false;
        }
        if task.session.is_none() {
            let mut session = MetadataPeer::new(
                task.info_hash,
                Self::torrent_peer_id_bytes(local_destination),
            );
            session.set_dht_enabled(dht);
            task.session = Some(session);
        }
        if task.stream_id.is_none() {
            if now < task.next_attempt {
                return true;
            }
            if task.deadline <= now {
                task.deadline = now + TORRENT_PEER_TIMEOUT;
            }
            if !self.remote_destinations.contains_key(&task.target) {
                let _ = self.lookup_leaseset_for(local_destination, task.target);
                if now >= task.deadline {
                    self.cleanup_magnet_task(task, TORRENT_PEER_RETRY);
                }
                return true;
            }
            match self.stream_connect(local_destination, task.target) {
                Ok(stream_id) => task.stream_id = Some(stream_id),
                Err(LiveError::NoTunnel) => {
                    if now >= task.deadline {
                        self.cleanup_magnet_task(task, TORRENT_PEER_RETRY);
                    }
                    return true;
                }
                Err(_) => {
                    self.cleanup_magnet_task(task, TORRENT_PEER_RETRY);
                    return true;
                }
            }
        }
        let stream_id = task.stream_id.expect("magnet stream");
        let stream_state = self.stream_state(stream_id);
        if stream_state == Some(StreamState::Established) && !task.initial_sent {
            let messages = match task.session.as_mut().map(MetadataPeer::queue_initial) {
                Some(Ok(messages)) => messages,
                _ => {
                    self.cleanup_magnet_task(task, TORRENT_PEER_RETRY);
                    return true;
                }
            };
            for message in messages {
                if self.stream_write(stream_id, &message).is_err() {
                    self.cleanup_magnet_task(task, TORRENT_PEER_RETRY);
                    return true;
                }
            }
            task.initial_sent = true;
            task.deadline = Instant::now() + TORRENT_PEER_TIMEOUT;
        }
        let data = self.stream_read(stream_id).unwrap_or_default();
        if !data.is_empty() {
            let batch = match task.session.as_mut().map(|session| session.receive(&data)) {
                Some(Ok(batch)) => batch,
                _ => {
                    self.cleanup_magnet_task(task, TORRENT_PEER_RETRY);
                    return true;
                }
            };
            let mut complete_meta = None;
            for event in batch.events {
                match event {
                    MetadataPeerEvent::MetadataComplete { meta } => complete_meta = Some(meta),
                    MetadataPeerEvent::MetadataRejected { .. } => {
                        self.cleanup_magnet_task(task, TORRENT_PEER_RETRY);
                        return true;
                    }
                    _ => {}
                }
            }
            if let Some(meta) = complete_meta {
                let dir = std::path::Path::new(&torrents_dir);
                if let Some(handler) = self.torrent_handler_mut(task.tunnel_index)
                    && let Ok((id, _)) = handler.registry_mut().add(meta.clone())
                {
                    let _ = save_torrent_metadata(dir, &meta);
                    if let Some(state) = handler.registry_mut().get_mut(id) {
                        let _ = initialize_torrent_files(dir, state);
                    }
                }
                self.cleanup_magnet_task(task, Duration::ZERO);
                return false;
            }
            for message in batch.outgoing {
                if self.stream_write(stream_id, &message).is_err() {
                    self.cleanup_magnet_task(task, TORRENT_PEER_RETRY);
                    return true;
                }
            }
        }
        let closed = self.stream_state(stream_id) != Some(StreamState::Established);
        if closed || now >= task.deadline {
            self.cleanup_magnet_task(task, TORRENT_PEER_RETRY);
        }
        true
    }

    fn process_magnet_tasks(&mut self) {
        let tasks = std::mem::take(&mut self.torrent_magnet_tasks);
        for mut task in tasks {
            if self.advance_magnet_task(&mut task) {
                self.torrent_magnet_tasks.push(task);
            }
        }
    }

    pub fn torrent_dht_node_count(&self, tunnel_index: usize) -> Option<usize> {
        self.torrent_dht
            .get(&tunnel_index)
            .map(|runtime| runtime.table.node_count())
    }

    fn init_torrent_dht(&mut self, tunnel_index: usize) {
        let Some(info) = self.torrent_tunnels.get(tunnel_index) else {
            return;
        };
        let local_bytes = *info.local_destination.as_bytes();
        let port = 6881 + (u16::from(local_bytes[0]) % 1000);
        let mut tail = [0u8; 14];
        for (index, byte) in tail.iter_mut().enumerate() {
            *byte = local_bytes[(index + 6) % 32] ^ local_bytes[(index * 3 + 1) % 32];
        }
        let derived = derive_node_id(&local_bytes, port, tail);
        let now_secs = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
        let (node_id, table, port) = if let Some(path) = &info.dht_store {
            match load_dht_store(path, &local_bytes, derived, port, now_secs) {
                Ok(store) => (store.node_id, store.table, store.port),
                Err(_) => (derived, RoutingTable::new(derived, now_secs), port),
            }
        } else {
            (derived, RoutingTable::new(derived, now_secs), port)
        };
        let mut seed = 0u64;
        for byte in &local_bytes[..8] {
            seed = (seed << 8) | u64::from(*byte);
        }
        if seed == 0 {
            seed = 1;
        }
        self.torrent_dht.insert(
            tunnel_index,
            DhtRuntime {
                node_id,
                port,
                table,
                torrents: BTreeMap::new(),
                incoming_tokens: BTreeMap::new(),
                pending: BTreeMap::new(),
                next_tx: seed,
                next_token: seed ^ 0x9e37_79b9_7f4a_7c15,
                store_path: info.dht_store.clone(),
                last_save: Instant::now(),
                last_tick: Instant::now(),
                next_explore: Instant::now() + Duration::from_secs(90),
                explore_target: None,
                explore_queried: BTreeSet::new(),
                explore_attempts: 0,
            },
        );
    }

    fn save_dht_runtime(runtime: &DhtRuntime, local_bytes: &[u8; 32]) {
        let Some(path) = &runtime.store_path else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let store = DhtStore {
            node_id: runtime.node_id,
            port: runtime.port,
            table: runtime.table.clone(),
        };
        let _ = save_dht_store(path, local_bytes, &store);
    }

    pub(super) fn shutdown_torrent_dht(&mut self) {
        let runtimes = std::mem::take(&mut self.torrent_dht);
        for (tunnel_index, runtime) in runtimes {
            if let Some(info) = self.torrent_tunnels.get(tunnel_index) {
                Self::save_dht_runtime(&runtime, info.local_destination.as_bytes());
            }
        }
    }

    pub fn torrent_dht_torrent_count(&self, tunnel_index: usize) -> Option<usize> {
        self.torrent_dht
            .get(&tunnel_index)
            .map(|runtime| runtime.torrents.len())
    }

    fn apply_dht_peers(&mut self, tunnel_index: usize, info_hash: [u8; 20], peers: &[[u8; 32]]) {
        if let Some(handler) = self.torrent_handler_mut(tunnel_index)
            && let Some(id) = handler.registry().find_id(&info_hash)
        {
            if let Some(state) = handler.registry_mut().get_mut(id) {
                for peer in peers {
                    if !state.peers.contains(peer) && state.peers.len() < MAX_TRACKER_PEERS {
                        state.peers.push(*peer);
                    }
                }
            } else if let Some(pending) = handler.registry_mut().get_pending_mut(id) {
                for peer in peers {
                    if !pending.peers.contains(peer) && pending.peers.len() < MAX_TRACKER_PEERS {
                        pending.peers.push(*peer);
                    }
                }
            }
        }
    }

    fn handle_dht_datagram(&mut self, tunnel_index: usize, datagram: &TorrentDatagram) {
        let Some(mut runtime) = self.torrent_dht.remove(&tunnel_index) else {
            return;
        };
        let Ok(message) = KrpcMessage::parse(&datagram.payload) else {
            self.torrent_dht.insert(tunnel_index, runtime);
            return;
        };
        let remote_bytes = *datagram.remote.as_bytes();
        let now_secs = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
        let now = Instant::now();
        let from_port = runtime.port;
        let mut outgoing: Vec<(Hash32, u16, Vec<u8>)> = Vec::new();
        let mut discovered: Vec<([u8; 20], Vec<[u8; 32]>)> = Vec::new();
        match message {
            KrpcMessage::Query { transaction, query } => {
                let node_port = datagram.from_port;
                if verify_node_id(query.node_id(), &remote_bytes, node_port)
                    && *query.node_id() != runtime.node_id
                {
                    let info = DhtNodeInfo {
                        id: *query.node_id(),
                        peer: remote_bytes,
                        port: node_port,
                    };
                    runtime.table.add(info, now_secs);
                }
                let response = match query {
                    KrpcQuery::Ping { .. } => Some(KrpcResponse {
                        id: runtime.node_id,
                        token: None,
                        values: Vec::new(),
                        nodes: Vec::new(),
                    }),
                    KrpcQuery::FindNode { target, .. } => {
                        let nodes = runtime
                            .table
                            .find_bucket_nodes(&target, MAX_DHT_NODES_IN_PACKET);
                        (!nodes.is_empty()).then_some(KrpcResponse {
                            id: runtime.node_id,
                            token: None,
                            values: Vec::new(),
                            nodes,
                        })
                    }
                    KrpcQuery::GetPeers { info_hash, .. } => {
                        runtime.next_token = runtime.next_token.wrapping_add(1).max(1);
                        let token = runtime.next_token;
                        runtime.incoming_tokens.insert(
                            token,
                            (datagram.remote, node_port, now + Duration::from_secs(600)),
                        );
                        let peers = runtime
                            .torrents
                            .get(&info_hash)
                            .map(|entry| entry.peers.peers(now_secs, 3 * 3600))
                            .unwrap_or_default();
                        if !peers.is_empty() {
                            Some(KrpcResponse {
                                id: runtime.node_id,
                                token: Some(token.to_be_bytes()),
                                values: peers,
                                nodes: Vec::new(),
                            })
                        } else {
                            let nodes = runtime
                                .table
                                .find_bucket_nodes(&info_hash, MAX_DHT_NODES_IN_PACKET);
                            Some(KrpcResponse {
                                id: runtime.node_id,
                                token: Some(token.to_be_bytes()),
                                values: Vec::new(),
                                nodes,
                            })
                        }
                    }
                    KrpcQuery::AnnouncePeer {
                        info_hash, token, ..
                    } => {
                        let key = u64::from_be_bytes(token);
                        let valid = runtime
                            .incoming_tokens
                            .get(&key)
                            .is_some_and(|(_, _, expires)| *expires > now);
                        if valid {
                            runtime
                                .torrents
                                .entry(info_hash)
                                .or_insert_with(|| DhtTorrentRuntime::new(now))
                                .peers
                                .add(remote_bytes, now_secs);
                            Some(KrpcResponse {
                                id: runtime.node_id,
                                token: None,
                                values: Vec::new(),
                                nodes: Vec::new(),
                            })
                        } else {
                            None
                        }
                    }
                };
                if let Some(response) = response
                    && let Ok(encoded) = (KrpcMessage::Response {
                        transaction,
                        response,
                    })
                    .encode()
                {
                    outgoing.push((datagram.remote, node_port.saturating_add(1), encoded));
                }
            }
            KrpcMessage::Response {
                transaction,
                response,
            } => {
                let mut valid_pending: Option<(Hash32, u16, DhtPendingKind)> = None;
                if transaction.len() == 8 {
                    let key = u64::from_be_bytes(transaction[..8].try_into().expect("8 bytes"));
                    if let Some(pending) = runtime.pending.remove(&key)
                        && pending.expires > now
                        && pending.peer == datagram.remote
                        && verify_node_id(&response.id, &remote_bytes, pending.port)
                    {
                        runtime.table.add(
                            DhtNodeInfo {
                                id: response.id,
                                peer: remote_bytes,
                                port: pending.port,
                            },
                            now_secs,
                        );
                        valid_pending = Some((pending.peer, pending.port, pending.kind));
                    }
                }
                if let Some((peer, port, kind)) = valid_pending {
                    for node in &response.nodes {
                        if node.id != runtime.node_id {
                            runtime.table.add(*node, now_secs);
                        }
                    }
                    if let DhtPendingKind::GetPeers { info_hash } = kind {
                        let mut token_to_announce = None;
                        {
                            let entry = runtime
                                .torrents
                                .entry(info_hash)
                                .or_insert_with(|| DhtTorrentRuntime::new(now));
                            if let Some(token) = response.token {
                                token_to_announce = Some(token);
                                entry.announce_tokens.push((
                                    peer,
                                    port.wrapping_add(1),
                                    token,
                                    now + Duration::from_secs(600),
                                ));
                            }
                            if !response.values.is_empty() {
                                for discovered_peer in &response.values {
                                    entry.peers.add(*discovered_peer, now_secs);
                                }
                                discovered.push((info_hash, response.values.clone()));
                            }
                        }
                        if token_to_announce.is_some() {
                            runtime.next_tx = runtime.next_tx.wrapping_add(1).max(1);
                            let transaction = runtime.next_tx;
                            if let Some(token) = token_to_announce
                                && let Ok(encoded) = (KrpcMessage::Query {
                                    transaction: transaction.to_be_bytes().to_vec(),
                                    query: KrpcQuery::AnnouncePeer {
                                        id: runtime.node_id,
                                        info_hash,
                                        token,
                                    },
                                })
                                .encode()
                            {
                                let target_port = port.wrapping_add(1);
                                outgoing.push((peer, target_port, encoded));
                                runtime.pending.insert(
                                    transaction,
                                    DhtPendingQuery {
                                        peer,
                                        port,
                                        kind: DhtPendingKind::AnnouncePeer,
                                        expires: now + Duration::from_secs(25),
                                    },
                                );
                            }
                        }
                    }
                }
            }
            KrpcMessage::Error { transaction, .. } => {
                if transaction.len() == 8 {
                    let key = u64::from_be_bytes(transaction[..8].try_into().expect("8 bytes"));
                    runtime.pending.remove(&key);
                }
            }
        }
        self.torrent_dht.insert(tunnel_index, runtime);
        for (info_hash, peers) in discovered {
            self.apply_dht_peers(tunnel_index, info_hash, &peers);
        }
        for (target, to_port, payload) in outgoing {
            let _ = self.send_sam_datagram(
                datagram.local,
                target,
                ghosts_i2p_client::sam::Style::Datagram(3),
                &payload,
                from_port,
                to_port,
            );
        }
    }

    fn torrent_dht_tick(&mut self) {
        if self.torrent_dht.is_empty() {
            return;
        }
        let now = Instant::now();
        let now_secs = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
        let indexes: Vec<usize> = self.torrent_dht.keys().copied().collect();
        for tunnel_index in indexes {
            let active_hashes: Vec<[u8; 20]> = self
                .torrent_handler(tunnel_index)
                .map(|handler| {
                    let mut hashes = Vec::new();
                    for state in handler
                        .registry()
                        .entries()
                        .into_iter()
                        .map(|(_, state)| state)
                    {
                        if state.status != ghosts_i2p_client::torrent::TorrentStatus::Stopped {
                            hashes.push(state.meta.info_hash);
                        }
                    }
                    for pending in handler
                        .registry()
                        .pending_entries()
                        .into_iter()
                        .map(|(_, pending)| pending)
                    {
                        hashes.push(pending.info_hash);
                    }
                    hashes
                })
                .unwrap_or_default();
            let Some(mut runtime) = self.torrent_dht.remove(&tunnel_index) else {
                continue;
            };
            let mut outgoing: Vec<(Hash32, u16, Vec<u8>)> = Vec::new();
            runtime
                .incoming_tokens
                .retain(|_, (_, _, expires)| *expires > now);
            runtime.pending.retain(|_, pending| pending.expires > now);
            if now.duration_since(runtime.last_tick) >= Duration::from_secs(5) {
                runtime.last_tick = now;
                runtime.table.delete_expired(now_secs, 855);
                if runtime.explore_target.is_none() && now >= runtime.next_explore {
                    runtime.explore_target = Some(next_dht_explore_target(&mut runtime));
                    runtime.explore_queried.clear();
                    runtime.explore_attempts = 0;
                }
                if let Some(target) = runtime.explore_target {
                    let pending_find = runtime.pending.values().any(|pending| {
                        matches!(pending.kind, DhtPendingKind::FindNode { target: active } if active == target)
                    });
                    if !pending_find {
                        let candidates: Vec<_> = runtime
                            .table
                            .find_bucket_nodes(&target, 64)
                            .into_iter()
                            .filter(|node| !runtime.explore_queried.contains(&node.id))
                            .take(3)
                            .collect();
                        if candidates.is_empty() || runtime.explore_attempts >= 8 {
                            runtime.explore_target = None;
                            runtime.explore_queried.clear();
                            runtime.explore_attempts = 0;
                            runtime.next_explore = now + Duration::from_secs(180);
                        } else {
                            for node in candidates {
                                if runtime.pending.len() >= 64 {
                                    break;
                                }
                                runtime.explore_queried.insert(node.id);
                                runtime.explore_attempts += 1;
                                runtime.next_tx = runtime.next_tx.wrapping_add(1).max(1);
                                let transaction = runtime.next_tx;
                                if let Ok(encoded) = (KrpcMessage::Query {
                                    transaction: transaction.to_be_bytes().to_vec(),
                                    query: KrpcQuery::FindNode {
                                        id: runtime.node_id,
                                        target,
                                    },
                                })
                                .encode()
                                {
                                    let peer = Hash32::from_bytes(node.peer);
                                    outgoing.push((peer, node.port, encoded));
                                    runtime.pending.insert(
                                        transaction,
                                        DhtPendingQuery {
                                            peer,
                                            port: node.port,
                                            kind: DhtPendingKind::FindNode { target },
                                            expires: now + Duration::from_secs(25),
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
                for entry in runtime.torrents.values_mut() {
                    entry.peers.cleanup(now_secs, 3 * 3600);
                    entry
                        .announce_tokens
                        .retain(|(_, _, _, expires)| *expires > now);
                }
                runtime.torrents.retain(|hash, entry| {
                    active_hashes.contains(hash)
                        || entry.peers.has_peers()
                        || !entry.announce_tokens.is_empty()
                });
                if runtime.pending.len() < 16 {
                    for node in runtime.table.nodes() {
                        if now_secs <= node.last_seen.saturating_add(740) {
                            continue;
                        }
                        if runtime.pending.len() >= 16 {
                            break;
                        }
                        runtime.next_tx = runtime.next_tx.wrapping_add(1).max(1);
                        let transaction = runtime.next_tx;
                        if let Ok(encoded) = (KrpcMessage::Query {
                            transaction: transaction.to_be_bytes().to_vec(),
                            query: KrpcQuery::Ping {
                                id: runtime.node_id,
                            },
                        })
                        .encode()
                        {
                            let target = Hash32::from_bytes(node.info.peer);
                            outgoing.push((target, node.info.port, encoded));
                            runtime.pending.insert(
                                transaction,
                                DhtPendingQuery {
                                    peer: target,
                                    port: node.info.port,
                                    kind: DhtPendingKind::Ping,
                                    expires: now + Duration::from_secs(25),
                                },
                            );
                        }
                    }
                }
            }
            for info_hash in &active_hashes {
                let should_discover = {
                    let entry = runtime
                        .torrents
                        .entry(*info_hash)
                        .or_insert_with(|| DhtTorrentRuntime::new(now));
                    let due = now >= entry.next_discovery;
                    if due {
                        entry.next_discovery = now + Duration::from_secs(60);
                    }
                    due
                };
                if should_discover {
                    let nodes = runtime.table.find_bucket_nodes(info_hash, 4);
                    for node in nodes {
                        if runtime.pending.len() >= 64 {
                            break;
                        }
                        runtime.next_tx = runtime.next_tx.wrapping_add(1).max(1);
                        let transaction = runtime.next_tx;
                        if let Ok(encoded) = (KrpcMessage::Query {
                            transaction: transaction.to_be_bytes().to_vec(),
                            query: KrpcQuery::GetPeers {
                                id: runtime.node_id,
                                info_hash: *info_hash,
                            },
                        })
                        .encode()
                        {
                            let target = Hash32::from_bytes(node.peer);
                            outgoing.push((target, node.port, encoded));
                            runtime.pending.insert(
                                transaction,
                                DhtPendingQuery {
                                    peer: target,
                                    port: node.port,
                                    kind: DhtPendingKind::GetPeers {
                                        info_hash: *info_hash,
                                    },
                                    expires: now + Duration::from_secs(25),
                                },
                            );
                        }
                    }
                }
            }
            if runtime.store_path.is_some()
                && now.duration_since(runtime.last_save) >= Duration::from_secs(60)
                && let Some(info) = self.torrent_tunnels.get(tunnel_index)
            {
                Self::save_dht_runtime(&runtime, info.local_destination.as_bytes());
                runtime.last_save = now;
            }
            let local_destination = self
                .torrent_tunnels
                .get(tunnel_index)
                .map(|tunnel| tunnel.local_destination);
            let from_port = runtime.port;
            self.torrent_dht.insert(tunnel_index, runtime);
            if let Some(local_destination) = local_destination {
                for (target, to_port, payload) in outgoing {
                    let _ = self.send_sam_datagram(
                        local_destination,
                        target,
                        ghosts_i2p_client::sam::Style::Datagram(3),
                        &payload,
                        from_port,
                        to_port,
                    );
                }
            }
        }
    }

    pub(super) fn collect_torrent_statuses(&self) -> Vec<TorrentStatus> {
        let mut statuses = Vec::new();
        for (tunnel_index, tunnel) in self.torrent_tunnels.iter().enumerate() {
            let Some(handler) = self.torrent_handler(tunnel_index) else {
                continue;
            };
            let dht = handler.dht_enabled();
            let common_trackers = handler.trackers().len();
            for (id, state) in handler.registry().entries() {
                statuses.push(TorrentStatus {
                    tunnel: tunnel.name.clone(),
                    id,
                    info_hash: hex_bytes(&state.meta.info_hash),
                    name: state.meta.name.clone(),
                    status: match state.status {
                        ghosts_i2p_client::torrent::TorrentStatus::Stopped => 0,
                        ghosts_i2p_client::torrent::TorrentStatus::Verifying => 2,
                        ghosts_i2p_client::torrent::TorrentStatus::Downloading => 4,
                        ghosts_i2p_client::torrent::TorrentStatus::Seeding => 6,
                    },
                    pending: false,
                    downloaded: state.downloaded,
                    total: state.meta.total_length,
                    uploaded: state.uploaded,
                    peers: state.peers.len(),
                    trackers: common_trackers.saturating_add(state.meta.trackers.len()),
                    dht,
                });
            }
            for (id, pending) in handler.registry().pending_entries() {
                statuses.push(TorrentStatus {
                    tunnel: tunnel.name.clone(),
                    id,
                    info_hash: hex_bytes(&pending.info_hash),
                    name: pending.name.clone().unwrap_or_default(),
                    status: 4,
                    pending: true,
                    downloaded: 0,
                    total: 0,
                    uploaded: 0,
                    peers: pending.peers.len(),
                    trackers: common_trackers.saturating_add(pending.trackers.len()),
                    dht,
                });
            }
        }
        statuses
    }

    fn torrent_tunnel_index_by_name(&self, name: &str) -> Result<usize, String> {
        self.torrent_tunnels
            .iter()
            .position(|tunnel| tunnel.name == name)
            .ok_or_else(|| "torrent tunnel not found".to_owned())
    }

    pub(super) fn apply_torrent_action(&mut self, action: TorrentAction) -> Result<String, String> {
        match action {
            TorrentAction::Start { tunnel, id } => {
                let index = self.torrent_tunnel_index_by_name(&tunnel)?;
                let handler = self
                    .torrent_handler_mut(index)
                    .ok_or_else(|| "torrent tunnel unavailable".to_owned())?;
                if handler.registry_mut().start(id) {
                    Ok(format!("torrent {id} started"))
                } else {
                    Err("torrent not found".to_owned())
                }
            }
            TorrentAction::Stop { tunnel, id } => {
                let index = self.torrent_tunnel_index_by_name(&tunnel)?;
                let handler = self
                    .torrent_handler_mut(index)
                    .ok_or_else(|| "torrent tunnel unavailable".to_owned())?;
                if handler.registry_mut().stop(id) {
                    Ok(format!("torrent {id} stopped"))
                } else {
                    Err("torrent not found".to_owned())
                }
            }
            TorrentAction::Verify { tunnel, id } => {
                let index = self.torrent_tunnel_index_by_name(&tunnel)?;
                let dir = self.torrent_tunnels[index].torrents_dir.clone();
                let handler = self
                    .torrent_handler_mut(index)
                    .ok_or_else(|| "torrent tunnel unavailable".to_owned())?;
                let state = handler
                    .registry_mut()
                    .get_mut(id)
                    .ok_or_else(|| "torrent not found".to_owned())?;
                let verified = verify_torrent_files(std::path::Path::new(&dir), state)
                    .map_err(|_| "torrent verification failed".to_owned())?;
                Ok(format!("torrent {id} verified {verified} pieces"))
            }
            TorrentAction::Reannounce { tunnel, id } => {
                let index = self.torrent_tunnel_index_by_name(&tunnel)?;
                let info_hash = {
                    let handler = self
                        .torrent_handler(index)
                        .ok_or_else(|| "torrent tunnel unavailable".to_owned())?;
                    handler
                        .registry()
                        .entries()
                        .into_iter()
                        .find_map(|(current, state)| {
                            (current == id).then_some(state.meta.info_hash)
                        })
                        .or_else(|| {
                            handler.registry().pending_entries().into_iter().find_map(
                                |(current, pending)| (current == id).then_some(pending.info_hash),
                            )
                        })
                        .ok_or_else(|| "torrent not found".to_owned())?
                };
                let tasks = std::mem::take(&mut self.torrent_tracker_tasks);
                let mut kept = Vec::new();
                for task in tasks {
                    if task.tunnel_index == index && task.info_hash == info_hash {
                        if let Some(stream_id) = task.stream_id {
                            self.finish_tracker_stream(stream_id);
                        }
                    } else {
                        kept.push(task);
                    }
                }
                self.torrent_tracker_tasks = kept;
                Ok(format!("torrent {id} reannounce scheduled"))
            }
            TorrentAction::Remove { tunnel, id } => {
                let index = self.torrent_tunnel_index_by_name(&tunnel)?;
                let handler = self
                    .torrent_handler_mut(index)
                    .ok_or_else(|| "torrent tunnel unavailable".to_owned())?;
                if handler.registry_mut().remove(id) {
                    Ok(format!("torrent {id} removed"))
                } else {
                    Err("torrent not found".to_owned())
                }
            }
            TorrentAction::AddMagnet { tunnel, magnet } => {
                let index = self.torrent_tunnel_index_by_name(&tunnel)?;
                let parsed = parse_magnet(&magnet).map_err(|_| "invalid magnet URI".to_owned())?;
                let dir = self.torrent_tunnels[index].torrents_dir.clone();
                let handler = self
                    .torrent_handler_mut(index)
                    .ok_or_else(|| "torrent tunnel unavailable".to_owned())?;
                let (id, created) = handler
                    .registry_mut()
                    .add_pending(
                        parsed.info_hash,
                        parsed.name.clone(),
                        parsed.trackers.clone(),
                    )
                    .map_err(|_| "torrent limit reached".to_owned())?;
                let _ = save_magnet_file(
                    std::path::Path::new(&dir),
                    &parsed.info_hash,
                    parsed.name.as_deref().unwrap_or(""),
                    parsed.trackers.first().map(String::as_str),
                );
                Ok(format!(
                    "magnet {} id {id}",
                    if created { "added" } else { "exists" }
                ))
            }
            TorrentAction::AddTracker { tunnel, tracker } => {
                let index = self.torrent_tunnel_index_by_name(&tunnel)?;
                let handler = self
                    .torrent_handler_mut(index)
                    .ok_or_else(|| "torrent tunnel unavailable".to_owned())?;
                if handler.add_tracker(&tracker) {
                    Ok("tracker added".to_owned())
                } else {
                    Err("invalid or duplicate tracker".to_owned())
                }
            }
            TorrentAction::SetDht { tunnel, enabled } => {
                let index = self.torrent_tunnel_index_by_name(&tunnel)?;
                let local_bytes = {
                    let info = self
                        .torrent_tunnels
                        .get(index)
                        .ok_or_else(|| "torrent tunnel not found".to_owned())?;
                    *info.local_destination.as_bytes()
                };
                let handler = self
                    .torrent_handler_mut(index)
                    .ok_or_else(|| "torrent tunnel unavailable".to_owned())?;
                handler.set_dht_enabled(enabled);
                if enabled {
                    if !self.torrent_dht.contains_key(&index) {
                        self.init_torrent_dht(index);
                    }
                } else if let Some(runtime) = self.torrent_dht.remove(&index) {
                    Self::save_dht_runtime(&runtime, &local_bytes);
                }
                Ok(format!(
                    "torrent tunnel DHT {}",
                    if enabled { "enabled" } else { "disabled" }
                ))
            }
        }
    }

    pub(super) fn collect_torrent_service_statuses(&self) -> Vec<ServiceStatus> {
        self.torrent_tunnels
            .iter()
            .map(|tunnel| ServiceStatus {
                name: tunnel.name.clone(),
                kind: "torrents".to_owned(),
                enabled: true,
                listen: if tunnel.rpc_port != 0 {
                    format!("{}:{}", tunnel.rpc_address, tunnel.rpc_port)
                } else {
                    String::new()
                },
                local_destination: b32_destination(tunnel.local_destination).unwrap_or_default(),
                target: tunnel.torrents_dir.clone(),
                acl: "local service".to_owned(),
                max_connections: MAX_TORRENT_RPC_CONNECTIONS,
                allowed_peers: Vec::new(),
            })
            .collect()
    }
}
