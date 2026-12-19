//! Bounded local web console (HTTP GET/HEAD only) on the live event loop.
use super::*;
use ghosts_core::http::{HttpLimits, Request as HttpRequest};

const MAX_WEB_CONNECTIONS: usize = 16;
const WEB_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_WEB_REQUEST: usize = 16 * 1024;

pub(super) struct WebConsole {
    pub listener: mio::net::TcpListener,
    pub auth_header: Option<String>,
    pub strict_host: bool,
    pub hostname: String,
    pub webroot: String,
}

pub(super) struct WebConn {
    pub stream: TcpStream,
    pub read_buf: Vec<u8>,
    pub write_buf: Vec<u8>,
    pub write_offset: usize,
    pub close_after_write: bool,
    pub created: Instant,
}

pub(super) fn standard_base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        out.push(ALPHABET[usize::from(b[0] >> 2)] as char);
        out.push(ALPHABET[usize::from(((b[0] & 0x03) << 4) | (b[1] >> 4))] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[usize::from(((b[1] & 0x0f) << 2) | (b[2] >> 6))] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[usize::from(b[2] & 0x3f)] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn constant_time_equal(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn response(
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &str,
    body: &str,
    head_only: bool,
) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\nConnection: close\r\n{extra_headers}\r\n",
        body.len()
    )
    .into_bytes();
    if !head_only {
        out.extend_from_slice(body.as_bytes());
    }
    out
}

fn status_page(node: &LiveNode, show_total_tcsr: bool, dark: bool) -> String {
    let outbound = node.tunnel_active();
    let outbound_pending = node.tunnel_pending();
    let uptime = node.started.elapsed().as_secs();
    let tcsr = if show_total_tcsr {
        let (started, successful) = node.total_tunnel_build_stats();
        let value = if started == 0 {
            "n/a".to_owned()
        } else {
            format!(
                "{:.1}% ({successful}/{started})",
                (successful as f64 * 100.0) / started as f64
            )
        };
        format!("<li>Total tunnel creation success rate: <code>{value}</code></li>")
    } else {
        String::new()
    };
    let floodfill = if node.floodfill_enabled() {
        let metrics = node.floodfill_metrics();
        format!(
            "<li>Floodfill: <code>enabled</code> (metadata leases {}, forwarded stores {}, lookups {}, rate-limited {})</li>",
            metrics.stored_leases,
            metrics.stores_forwarded,
            metrics.lookups_served.saturating_add(metrics.lookup_hints),
            metrics.rate_limited
        )
    } else {
        String::new()
    };
    let (background, foreground, muted, accent) = if dark {
        ("#111827", "#f3f4f6", "#374151", "#93c5fd")
    } else {
        ("#ffffff", "#111827", "#f3f4f6", "#1d4ed8")
    };
    format!(
        "<!doctype html><html lang=\"en\" data-theme=\"{}\"\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Ghosts I2P Router</title><style>body{{font-family:system-ui,sans-serif;max-width:760px;margin:2rem auto;padding:0 1rem;line-height:1.5;background:{background};color:{foreground}}}code{{background:{muted};color:{foreground};padding:.1rem .3rem}}a{{color:{accent}}}li{{margin:.25rem 0}}</style></head><body><h1>Ghosts I2P Router</h1><p><strong>Experimental software — no anonymity protection is claimed.</strong></p><ul><li>Network: <code>{}</code></li><li>NetDb routers: <code>{}</code></li><li>Established peers: <code>{}</code></li><li>NTCP2 connections: <code>{}</code></li><li>Outbound tunnels: <code>{}</code> (pending {})</li><li>Inbound tunnels: <code>{}</code></li><li>Local destinations: <code>{}</code></li><li>Address book entries: <code>{}</code></li><li>Uptime: <code>{}s</code></li>{tcsr}{floodfill}</ul><p>Local status console. Daemon management uses the private Unix control socket.</p></body></html>",
        if dark { "dark" } else { "light" },
        node.network(),
        node.engine.router_count(),
        node.established_peers().len(),
        node.connections.len(),
        outbound,
        outbound_pending,
        node.inbound_tunnel_count(),
        node.local_destinations.len(),
        node.address_book.local().len() + node.address_book.subscriptions().len(),
        uptime,
    )
}
impl LiveNode {
    pub fn web_console_addr(&self) -> Option<SocketAddr> {
        self.web_console
            .as_ref()
            .and_then(|console| console.listener.local_addr().ok())
    }

    pub(super) fn accept_web_console(&mut self) -> Result<(), LiveError> {
        let Some(console) = self.web_console.take() else {
            return Ok(());
        };
        let result = loop {
            match console.listener.accept() {
                Ok((mut stream, _)) => {
                    if self.web_conns.len() >= MAX_WEB_CONNECTIONS {
                        drop(stream);
                        continue;
                    }
                    if let Err(error) = stream.set_nodelay(true) {
                        return Err(error.into());
                    }
                    let id = self.next_web_id;
                    self.next_web_id = self.next_web_id.wrapping_add(1);
                    if id == 0 || TOKEN_WEB_BASE + id >= TOKEN_WEB_BASE + 300_000 {
                        self.next_web_id = 1;
                        drop(stream);
                        continue;
                    }
                    let token = Token(TOKEN_WEB_BASE + id);
                    if let Err(error) =
                        self.poll
                            .registry()
                            .register(&mut stream, token, Interest::READABLE)
                    {
                        break Err(error.into());
                    }
                    self.web_conns.insert(
                        id,
                        WebConn {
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
        self.web_console = Some(console);
        result
    }

    fn web_request_response(&self, request: &HttpRequest) -> Vec<u8> {
        let head_only = request.method == "HEAD";
        let Some(console) = self.web_console.as_ref() else {
            return response(
                503,
                "Service Unavailable",
                "text/plain",
                "",
                "unavailable",
                head_only,
            );
        };
        if request.method != "GET" && !head_only {
            return response(
                405,
                "Method Not Allowed",
                "text/plain",
                "Allow: GET, HEAD\r\n",
                "method not allowed",
                head_only,
            );
        }
        if console.strict_host {
            let supplied = request.header("Host").unwrap_or("");
            let host_only = if let Some(rest) = supplied.strip_prefix('[') {
                rest.split(']').next().unwrap_or("")
            } else {
                supplied.split(':').next().unwrap_or("")
            };
            if host_only.is_empty() || !host_only.eq_ignore_ascii_case(&console.hostname) {
                return response(
                    400,
                    "Bad Request",
                    "text/plain",
                    "",
                    "invalid host",
                    head_only,
                );
            }
        }
        if let Some(expected) = &console.auth_header {
            let supplied = request.header("Authorization").unwrap_or("");
            if !constant_time_equal(supplied, expected) {
                return response(
                    401,
                    "Unauthorized",
                    "text/plain",
                    "WWW-Authenticate: Basic realm=\"Ghosts\"\r\n",
                    "authentication required",
                    head_only,
                );
            }
        }
        let path = if request.url.path.is_empty() {
            "/"
        } else {
            request.url.path.as_str()
        };
        let root = console.webroot.trim_end_matches('/');
        let route = if root.is_empty() {
            Some(path)
        } else if path == root {
            Some("/")
        } else {
            path.strip_prefix(root).filter(|rest| rest.starts_with('/'))
        };
        match route {
            Some("/") => {
                let body = status_page(
                    self,
                    self.config.http_show_total_tcsr,
                    self.config.http_theme == "dark",
                );
                response(200, "OK", "text/html; charset=utf-8", "", &body, head_only)
            }
            _ => response(404, "Not Found", "text/plain", "", "not found", head_only),
        }
    }

    pub(super) fn web_event(
        &mut self,
        id: usize,
        readable: bool,
        writable: bool,
    ) -> Result<(), LiveError> {
        let Some(mut conn) = self.web_conns.remove(&id) else {
            return Ok(());
        };
        let now = Instant::now();
        if now.duration_since(conn.created) > WEB_TIMEOUT {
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
                        if conn.read_buf.len() + n > MAX_WEB_REQUEST {
                            conn.write_buf = response(
                                431,
                                "Request Header Fields Too Large",
                                "text/plain",
                                "",
                                "request too large",
                                false,
                            );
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
                max_header_bytes: MAX_WEB_REQUEST,
                max_headers: 64,
                max_chunk: 0,
                max_body: 0,
            };
            match HttpRequest::parse(&conn.read_buf, &limits) {
                Ok(Some((request, _))) => {
                    let reply = self.web_request_response(&request);
                    conn.write_buf = reply;
                    conn.write_offset = 0;
                    conn.read_buf.clear();
                    conn.close_after_write = true;
                    queued = true;
                }
                Ok(None) => {}
                Err(_) => {
                    conn.write_buf =
                        response(400, "Bad Request", "text/plain", "", "bad request", false);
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
                    Token(TOKEN_WEB_BASE + id),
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
                    Token(TOKEN_WEB_BASE + id),
                    Interest::READABLE,
                )?;
            }
        }
        self.web_conns.insert(id, conn);
        Ok(())
    }

    pub(super) fn web_tick(&mut self) {
        let now = Instant::now();
        let expired: Vec<usize> = self
            .web_conns
            .iter()
            .filter_map(|(&id, conn)| {
                (now.duration_since(conn.created) > WEB_TIMEOUT).then_some(id)
            })
            .collect();
        for id in expired {
            self.web_conns.remove(&id);
        }
        let pending: Vec<usize> = self
            .web_conns
            .iter()
            .filter_map(|(&id, conn)| (!conn.write_buf.is_empty()).then_some(id))
            .collect();
        for id in pending {
            let _ = self.web_event(id, false, true);
        }
    }
}
