//! Bounded local HTTP JSON-RPC/web listener and torrent directory runtime for
//! configured `type=torrents` tunnel sections. Runs directly on the mio poll
//! loop without clearnet proxies or external dependencies.
use super::*;
use ghosts_client::torrent_http::{TorrentHttpResponse, TorrentHttpRouter};
use ghosts_client::torrent_rpc::{MAX_RPC_REQUEST, TorrentRpcHandler};
use ghosts_client::torrent_storage::{initialize_torrent_files, load_torrent_directory};
use ghosts_core::config::TorrentTunnelSpec;
use ghosts_core::http::{HttpLimits, Request as HttpParseRequest};

pub(super) const MAX_TORRENT_RPC_CONNECTIONS: usize = 64;
pub(super) const MAX_TORRENT_SERVERS: usize = 128;
pub(super) const MAX_TORRENT_RPC_REQUEST: usize = MAX_RPC_REQUEST + 32 * 1024;
const TORRENT_RPC_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TORRENT_HEADER: usize = 16 * 1024;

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

pub(super) struct TorrentConn {
    pub(super) server_index: usize,
    pub(super) stream: TcpStream,
    pub(super) read_buf: Vec<u8>,
    pub(super) write_buf: Vec<u8>,
    pub(super) write_offset: usize,
    pub(super) close_after_write: bool,
    pub(super) created: Instant,
}

pub(super) struct TorrentTunnelInfo {
    pub(super) name: String,
    pub(super) local_destination: Hash32,
    pub(super) torrents_dir: String,
    pub(super) rpc_address: IpAddr,
    pub(super) rpc_port: u16,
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
            let auth = spec
                .rpc_auth
                .then_some((spec.rpc_user.as_str(), spec.rpc_pass.as_str()));
            if spec.rpc_port != 0 {
                let address = SocketAddr::new(spec.rpc_address, spec.rpc_port);
                let key = Some((spec.rpc_address, spec.rpc_port));
                if let Some(server_index) = self
                    .torrent_servers
                    .iter()
                    .position(|server| server.key() == key)
                {
                    self.torrent_servers[server_index]
                        .router_mut()
                        .add_tunnel(&spec.rpc_path, handler, auth, spec.web)
                        .map_err(|_| LiveError::Config)?;
                } else {
                    if self.torrent_servers.len() >= MAX_TORRENT_SERVERS {
                        return Err(LiveError::Capacity);
                    }
                    let mut listener = TcpListener::bind(address)?;
                    let index = self.torrent_servers.len();
                    let token = Token(TOKEN_TORRENT_LISTENER_BASE + index);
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
            });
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
            })
            .collect()
    }
}
