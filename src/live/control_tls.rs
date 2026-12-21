//! Nonblocking HTTPS I2PControl listener layered on the pure-Rust TLS provider.
use super::*;
use ghosts_i2p_core::http::{HttpLimits, Request as HttpRequest};
use rustls::ServerConnection;

const TLS_CONTROL_MAX_CONNECTIONS: usize = 16;
const TLS_CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_TLS_CONTROL_INPUT: usize = MAX_REQUEST + 16 * 1024;

pub(super) struct TlsControlConn {
    stream: TcpStream,
    tls: ServerConnection,
    read_buf: Vec<u8>,
    close_after_write: bool,
    close_notify_sent: bool,
    created: Instant,
    last_activity: Instant,
}

impl LiveNode {
    /// Bind an HTTPS I2PControl listener using a PEM certificate chain and a
    /// PKCS#8/PKCS#1 RSA or Ed25519 private key. Only loopback/local endpoints
    /// should be configured unless the operator sets a control password.
    pub fn enable_control_tls(
        &mut self,
        listen: SocketAddr,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<SocketAddr, LiveError> {
        if self.control_tls_listener.is_some() {
            return Err(LiveError::Config);
        }
        let config = crate::reseed_tls::server_config_from_pem(cert_pem, key_pem)
            .map_err(|_| LiveError::Config)?;
        let mut listener = mio::net::TcpListener::bind(listen)?;
        let addr = listener.local_addr()?;
        self.poll.registry().register(
            &mut listener,
            super::TOKEN_CONTROL_TLS_LISTENER,
            Interest::READABLE,
        )?;
        self.control_tls_listener = Some(listener);
        self.control_tls_config = Some(config);
        self.control.get_or_insert_with(Control::local);
        Ok(addr)
    }

    pub fn control_tls_addr(&self) -> Option<SocketAddr> {
        self.control_tls_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
    }

    pub(super) fn accept_control_tls(&mut self) -> Result<(), LiveError> {
        let Some(listener) = self.control_tls_listener.as_mut() else {
            return Ok(());
        };
        let config = self
            .control_tls_config
            .clone()
            .ok_or(LiveError::NotConfigured)?;
        loop {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    if self.control_tls_conns.len() >= TLS_CONTROL_MAX_CONNECTIONS {
                        drop(stream);
                        continue;
                    }
                    let Ok(tls) = ServerConnection::new(config.clone()) else {
                        drop(stream);
                        continue;
                    };
                    let id = self.next_tls_control_id;
                    self.next_tls_control_id = self.next_tls_control_id.wrapping_add(1);
                    if id == 0
                        || super::TOKEN_TLS_CONTROL_BASE + id
                            >= super::TOKEN_TLS_CONTROL_BASE + 300_000
                    {
                        self.next_tls_control_id = 1;
                        drop(stream);
                        continue;
                    }
                    if stream.set_nodelay(true).is_err() {
                        drop(stream);
                        continue;
                    }
                    let token = Token(super::TOKEN_TLS_CONTROL_BASE + id);
                    if self
                        .poll
                        .registry()
                        .register(&mut stream, token, Interest::READABLE | Interest::WRITABLE)
                        .is_err()
                    {
                        drop(stream);
                        continue;
                    }
                    let now = Instant::now();
                    self.control_tls_conns.insert(
                        id,
                        TlsControlConn {
                            stream,
                            tls,
                            read_buf: Vec::new(),
                            close_after_write: false,
                            close_notify_sent: false,
                            created: now,
                            last_activity: now,
                        },
                    );
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    pub(super) fn tls_control_tick(&mut self) {
        let ids: Vec<usize> = self.control_tls_conns.keys().copied().collect();
        for id in ids {
            let _ = self.tls_control_service(id, false, false);
        }
    }

    pub(super) fn tls_control_event(
        &mut self,
        id: usize,
        readable: bool,
        writable: bool,
    ) -> Result<(), LiveError> {
        let _ = self.tls_control_service(id, readable, writable);
        Ok(())
    }

    fn tls_control_service(
        &mut self,
        id: usize,
        readable: bool,
        writable: bool,
    ) -> Result<bool, LiveError> {
        let Some(mut conn) = self.control_tls_conns.remove(&id) else {
            return Ok(false);
        };
        let now = Instant::now();
        if now.duration_since(conn.created) > TLS_CONTROL_TIMEOUT {
            return Ok(false);
        }
        if readable {
            conn.last_activity = now;
            let mut eof = false;
            loop {
                match conn.tls.read_tls(&mut conn.stream) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(_) => {
                        if conn.tls.process_new_packets().is_err() {
                            return Ok(false);
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Ok(false),
                }
            }
            loop {
                let mut buffer = [0u8; 4096];
                match conn.tls.reader().read(&mut buffer) {
                    Ok(0) => break,
                    Ok(n) => {
                        if conn.read_buf.len() + n > MAX_TLS_CONTROL_INPUT {
                            return Ok(false);
                        }
                        conn.read_buf.extend_from_slice(&buffer[..n]);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Ok(false),
                }
            }
            if eof {
                conn.close_after_write = true;
            }
            if self.tls_control_process_http(&mut conn).is_err() {
                return Ok(false);
            }
        }
        if writable || conn.tls.wants_write() {
            let _ = writable;
        }
        if self.flush_tls_control(&mut conn).is_err() {
            return Ok(false);
        }
        if !conn.tls.is_handshaking() && conn.close_after_write && !conn.close_notify_sent {
            conn.tls.send_close_notify();
            conn.close_notify_sent = true;
            if self.flush_tls_control(&mut conn).is_err() {
                return Ok(false);
            }
        }
        let keep = !conn.close_notify_sent
            || conn.tls.wants_write()
            || (!conn.close_notify_sent
                && !conn.close_after_write
                && conn.last_activity.elapsed() < TLS_CONTROL_TIMEOUT);
        if keep {
            self.control_tls_conns.insert(id, conn);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn flush_tls_control(&mut self, conn: &mut TlsControlConn) -> Result<(), LiveError> {
        while conn.tls.wants_write() {
            match conn.tls.write_tls(&mut conn.stream) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    fn tls_control_process_http(&mut self, conn: &mut TlsControlConn) -> Result<(), LiveError> {
        if conn.close_after_write || conn.read_buf.is_empty() {
            return Ok(());
        }
        let limits = HttpLimits {
            max_header_bytes: 16 * 1024,
            max_headers: 64,
            max_chunk: 0,
            max_body: MAX_REQUEST,
        };
        let parsed = match HttpRequest::parse(&conn.read_buf, &limits) {
            Ok(Some(value)) => value,
            Ok(None) => return Ok(()),
            Err(_) => {
                self.queue_tls_control_response(
                    conn,
                    400,
                    "Bad Request",
                    b"{\"error\":\"bad request\"}",
                );
                return Ok(());
            }
        };
        let (request, header_len) = parsed;
        if request.method != "POST" {
            self.queue_tls_control_response(
                conn,
                405,
                "Method Not Allowed",
                b"{\"error\":\"POST required\"}",
            );
            return Ok(());
        }
        if request.header("Transfer-Encoding").is_some() {
            self.queue_tls_control_response(
                conn,
                400,
                "Bad Request",
                b"{\"error\":\"unsupported framing\"}",
            );
            return Ok(());
        }
        let body_len = match request.header("Content-Length") {
            Some(value) => match value.trim().parse::<usize>() {
                Ok(len) if len <= MAX_REQUEST => len,
                _ => {
                    self.queue_tls_control_response(
                        conn,
                        413,
                        "Payload Too Large",
                        b"{\"error\":\"too large\"}",
                    );
                    return Ok(());
                }
            },
            None => 0,
        };
        let end = header_len
            .checked_add(body_len)
            .ok_or(LiveError::Oversized)?;
        if conn.read_buf.len() < end {
            return Ok(());
        }
        let body = conn.read_buf[header_len..end].to_vec();
        let now = self.wall()?.seconds();
        let response = match self.control.as_mut() {
            Some(control) => control.handle(&body, now),
            None => b"{\"id\":null,\"result\":null,\"error\":{\"code\":-32603,\"message\":\"control unavailable\"}}".to_vec(),
        };
        if let Some(control) = self.control.as_ref() {
            if control.shutdown_requested() {
                self.shutdown_requested = true;
            }
            if control.restart_requested() {
                self.restart_requested = true;
            }
        }
        let response = std::str::from_utf8(&response)
            .unwrap_or("{}")
            .as_bytes()
            .to_vec();
        self.queue_tls_control_response(conn, 200, "OK", &response);
        Ok(())
    }

    fn queue_tls_control_response(
        &self,
        conn: &mut TlsControlConn,
        code: u16,
        reason: &str,
        body: &[u8],
    ) {
        let head = format!(
            "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        {
            let mut writer = conn.tls.writer();
            let _ = writer.write_all(head.as_bytes());
            let _ = writer.write_all(body);
        }
        conn.close_after_write = true;
    }
}
