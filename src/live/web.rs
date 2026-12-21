//! Bounded local web console (HTTP GET/HEAD only) on the live event loop.
use super::*;
use ghosts_i2p_core::{
    http::{HttpLimits, Request as HttpRequest},
    i18n::{self, Language},
};
use std::fmt::Write as _;

const MAX_WEB_CONNECTIONS: usize = 16;
const WEB_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_WEB_REQUEST: usize = 16 * 1024;
const MAX_WEB_LOG_ROWS: usize = 256;

const STYLE: &str = ":root{--bg:#ffffff;--fg:#111827;--muted:#f3f4f6;--line:#d1d5db;--accent:#1d4ed8;--header:#eef2ff}html[data-theme=dark]{--bg:#111827;--fg:#f3f4f6;--muted:#1f2937;--line:#374151;--accent:#93c5fd;--header:#1e293b}*{box-sizing:border-box}body{font-family:system-ui,sans-serif;max-width:1180px;margin:0 auto;padding:1rem;line-height:1.5;background:var(--bg);color:var(--fg)}header{display:flex;flex-wrap:wrap;gap:1rem;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);padding-bottom:.75rem;margin-bottom:1rem}h1{font-size:1.4rem;margin:0}h2{font-size:1.2rem;margin:1.25rem 0 .5rem}h3{font-size:1.05rem;margin:1rem 0 .5rem}nav{display:flex;flex-wrap:wrap;gap:.5rem}nav a{padding:.25rem .55rem;border-radius:.35rem;color:var(--accent);text-decoration:none}nav a.active{background:var(--header);font-weight:600}code{background:var(--muted);color:var(--fg);padding:.1rem .3rem;border-radius:.25rem}table{border-collapse:collapse;width:100%;font-size:.92rem}th,td{border-bottom:1px solid var(--line);padding:.4rem .5rem;text-align:left;vertical-align:top;word-break:break-word}th{background:var(--header)}.table-wrap{overflow-x:auto}.stats{list-style:none;padding:0;display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:.4rem 1.25rem}.filters{display:flex;flex-wrap:wrap;gap:.75rem;align-items:end;margin:.75rem 0}.filters label{display:flex;flex-direction:column;font-size:.85rem;gap:.2rem}.filters input,.filters select,.filters button{font:inherit;padding:.3rem .45rem;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:.3rem}.empty{color:var(--fg);opacity:.75}footer{border-top:1px solid var(--line);margin-top:2rem;padding-top:.75rem;font-size:.88rem;opacity:.9}.mono{font-family:ui-monospace,monospace;font-size:.85rem;white-space:pre-wrap}";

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

fn tr(language: Language, key: &str) -> &'static str {
    i18n::translate(language.code, key)
}

fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn page(
    language: Language,
    heading_key: &str,
    active: &str,
    base: &str,
    dark: bool,
    body: &str,
) -> String {
    let theme = if dark { "dark" } else { "light" };
    let mut out = String::with_capacity(4096 + body.len());
    let _ = write!(
        out,
        "<!doctype html><html lang=\"{}\" data-theme=\"{theme}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{} — {}</title><style>{STYLE}</style></head><body><header><h1>{}</h1><nav>",
        escape_html(language.html_tag),
        escape_html(tr(language, heading_key)),
        escape_html(tr(language, "title")),
        escape_html(tr(language, "title")),
    );
    let items = [
        ("status", "nav_status", base.to_owned()),
        ("tunnels", "nav_tunnels", format!("{base}tunnels")),
        ("peers", "nav_peers", format!("{base}peers")),
        ("logs", "nav_logs", format!("{base}logs")),
        ("config", "nav_config", format!("{base}config")),
    ];
    for (id, key, href) in items {
        let class = if id == active {
            " class=\"active\""
        } else {
            ""
        };
        let _ = write!(
            out,
            "<a href=\"{}\"{class}>{}</a>",
            escape_html(&href),
            escape_html(tr(language, key))
        );
    }
    let _ = write!(
        out,
        "</nav></header><main><h2>{}</h2>{body}</main><footer><p><strong>{}</strong></p><p>{}</p></footer></body></html>",
        escape_html(tr(language, heading_key)),
        escape_html(tr(language, "notice")),
        escape_html(tr(language, "footer")),
    );
    out
}

fn table(language: Language, headers: &[&str], rows: Vec<Vec<String>>) -> String {
    if rows.is_empty() {
        return format!(
            "<p class=\"empty\">{}</p>",
            escape_html(tr(language, "none"))
        );
    }
    let mut out = String::from("<div class=\"table-wrap\"><table><thead><tr>");
    for header in headers {
        let _ = write!(out, "<th>{}</th>", escape_html(tr(language, header)));
    }
    out.push_str("</tr></thead><tbody>");
    for row in rows {
        out.push_str("<tr>");
        for cell in row {
            let _ = write!(out, "<td>{}</td>", escape_html(&cell));
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></div>");
    out
}

fn yes_no(language: Language, value: bool) -> &'static str {
    if value {
        tr(language, "yes")
    } else {
        tr(language, "no")
    }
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

    fn dashboard_page(&self, language: Language, base: &str, dark: bool) -> String {
        let outbound = self.tunnel_active();
        let outbound_pending = self.tunnel_pending();
        let uptime = self.started.elapsed().as_secs();
        let mut body = String::from("<ul class=\"stats\">");
        let _ = write!(
            body,
            "<li>{}: <code>{}</code></li>",
            tr(language, "network"),
            self.network()
        );
        let _ = write!(
            body,
            "<li>{}: <code>{}</code></li>",
            tr(language, "netdb_routers"),
            self.engine.router_count()
        );
        let _ = write!(
            body,
            "<li>{}: <code>{}</code></li>",
            tr(language, "peers"),
            self.established_peers().len()
        );
        let _ = write!(
            body,
            "<li>{}: <code>{}</code></li>",
            tr(language, "ntcp2_connections"),
            self.connections.len()
        );
        let _ = write!(
            body,
            "<li>{}: <code>{}</code> ({} {})</li>",
            tr(language, "outbound_tunnels"),
            outbound,
            tr(language, "pending"),
            outbound_pending
        );
        let _ = write!(
            body,
            "<li>{}: <code>{}</code></li>",
            tr(language, "inbound_tunnels"),
            self.inbound_tunnel_count()
        );
        let _ = write!(
            body,
            "<li>{}: <code>{}</code></li>",
            tr(language, "local_destinations"),
            self.local_destinations.len()
        );
        let _ = write!(
            body,
            "<li>{}: <code>{}</code></li>",
            tr(language, "address_book_entries"),
            self.address_book.local().len() + self.address_book.subscriptions().len()
        );
        let _ = write!(
            body,
            "<li>{}: <code>{uptime}s</code></li>",
            tr(language, "uptime")
        );
        if self.config.http_show_total_tcsr {
            let (started, successful) = self.total_tunnel_build_stats();
            let value = if started == 0 {
                "n/a".to_owned()
            } else {
                format!(
                    "{:.1}% ({successful}/{started})",
                    (successful as f64 * 100.0) / started as f64
                )
            };
            let _ = write!(
                body,
                "<li>{}: <code>{}</code></li>",
                tr(language, "total_tcsr"),
                escape_html(&value)
            );
        }
        if self.floodfill_enabled() {
            let metrics = self.floodfill_metrics();
            let _ = write!(
                body,
                "<li>{}: <code>{}</code> ({} <code>{}</code>, {} <code>{}</code>, {} <code>{}</code>, {} <code>{}</code>)</li>",
                tr(language, "floodfill"),
                tr(language, "enabled"),
                tr(language, "metadata_leases"),
                metrics.stored_leases,
                tr(language, "forwarded_stores"),
                metrics.stores_forwarded,
                tr(language, "lookups"),
                metrics.lookups_served.saturating_add(metrics.lookup_hints),
                tr(language, "rate_limited"),
                metrics.rate_limited,
            );
        }
        body.push_str("</ul>");
        page(language, "status_heading", "status", base, dark, &body)
    }

    fn tunnels_page(&self, language: Language, base: &str, dark: bool) -> String {
        let services = self.collect_service_statuses();
        let service_rows = services
            .into_iter()
            .map(|service| {
                vec![
                    service.name,
                    service.kind,
                    yes_no(language, service.enabled).to_owned(),
                    service.listen,
                    service.local_destination,
                    service.target,
                    service.acl,
                    service.max_connections.to_string(),
                ]
            })
            .collect();
        let tunnels = self.collect_tunnel_details();
        let tunnel_rows = tunnels
            .into_iter()
            .map(|tunnel| {
                vec![
                    tunnel.direction,
                    tunnel.state,
                    tunnel.first_hop,
                    tunnel.hops.to_string(),
                    tunnel.age_seconds.to_string(),
                    tunnel.tunnel_id.to_string(),
                ]
            })
            .collect();
        let mut body = String::from("<h3>");
        body.push_str(&escape_html(tr(language, "services_heading")));
        body.push_str("</h3>");
        body.push_str(&table(
            language,
            &[
                "name",
                "kind",
                "enabled_label",
                "listen",
                "local_destination",
                "target",
                "acl",
                "max_connections",
            ],
            service_rows,
        ));
        body.push_str("<h3>");
        body.push_str(&escape_html(tr(language, "tunnels_list_heading")));
        body.push_str("</h3>");
        body.push_str(&table(
            language,
            &[
                "direction",
                "state",
                "first_hop",
                "hops",
                "age",
                "tunnel_id",
            ],
            tunnel_rows,
        ));
        page(language, "tunnels_heading", "tunnels", base, dark, &body)
    }

    fn peers_page(&mut self, language: Language, base: &str, dark: bool) -> String {
        let peers = self.collect_peer_statuses();
        let rows = peers
            .into_iter()
            .map(|peer| {
                let country = match (peer.country.is_empty(), peer.country_name.is_empty()) {
                    (false, false) => format!("{} {}", peer.country, peer.country_name),
                    (false, true) => peer.country,
                    (true, false) => peer.country_name,
                    (true, true) => String::new(),
                };
                vec![
                    peer.router,
                    peer.transport,
                    peer.endpoint,
                    country,
                    peer.caps,
                    peer.version,
                    peer.addresses.to_string(),
                ]
            })
            .collect();
        let body = table(
            language,
            &[
                "router_hash",
                "transport",
                "endpoint",
                "country",
                "capabilities",
                "version",
                "addresses",
            ],
            rows,
        );
        page(language, "peers_heading", "peers", base, dark, &body)
    }

    fn logs_page(
        &self,
        language: Language,
        base: &str,
        dark: bool,
        limit: usize,
        level: Option<&str>,
    ) -> String {
        let (logs, dropped) = match self.control.as_ref() {
            Some(control) => (
                control.log_snapshot(limit, level),
                control.logs_dropped_count(),
            ),
            None => (Vec::new(), 0),
        };
        let action = format!("{base}logs");
        let mut body = String::from("<form class=\"filters\" method=\"get\" action=\"");
        body.push_str(&escape_html(&action));
        body.push_str("\"><label>");
        body.push_str(&escape_html(tr(language, "logs_limit")));
        let _ = write!(
            body,
            " <input type=\"number\" name=\"limit\" min=\"1\" max=\"{MAX_WEB_LOG_ROWS}\" value=\"{limit}\"></label><label>"
        );
        body.push_str(&escape_html(tr(language, "logs_level_filter")));
        body.push_str("<select name=\"level\"><option value=\"\">");
        body.push_str(&escape_html(tr(language, "all_levels")));
        body.push_str("</option>");
        for option in ["debug", "info", "warn", "error", "critical"] {
            let selected = if level == Some(option) {
                " selected"
            } else {
                ""
            };
            let _ = write!(
                body,
                "<option value=\"{option}\"{selected}>{option}</option>"
            );
        }
        body.push_str("</select></label><button type=\"submit\">");
        body.push_str(&escape_html(tr(language, "apply")));
        body.push_str("</button></form>");
        let _ = write!(
            body,
            "<p>{}: <code>{dropped}</code></p>",
            tr(language, "logs_dropped")
        );
        let rows = logs
            .into_iter()
            .map(|entry| {
                vec![
                    entry.time.to_string(),
                    entry.level,
                    entry.source,
                    entry.message,
                ]
            })
            .collect();
        body.push_str(&table(
            language,
            &["time", "level", "source", "message"],
            rows,
        ));
        page(language, "logs_heading", "logs", base, dark, &body)
    }

    fn config_page(&self, language: Language, base: &str, dark: bool, view: &ConfigView) -> String {
        let none = tr(language, "none");
        let list = |values: &[String]| {
            if values.is_empty() {
                none.to_owned()
            } else {
                values.join(", ")
            }
        };
        let rows = vec![
            vec![
                tr(language, "bandwidth").to_owned(),
                view.bandwidth_kbps.to_string(),
            ],
            vec![tr(language, "log_level").to_owned(), view.log_level.clone()],
            vec![tr(language, "share").to_owned(), view.share.to_string()],
            vec![
                tr(language, "ntp_enabled").to_owned(),
                yes_no(language, view.ntp_enabled).to_owned(),
            ],
            vec![
                tr(language, "ntp_interval").to_owned(),
                view.ntp_interval_hours.to_string(),
            ],
            vec![
                tr(language, "ntp_servers").to_owned(),
                list(&view.ntp_servers),
            ],
            vec![
                tr(language, "persist_profiles").to_owned(),
                yes_no(language, view.persist_profiles).to_owned(),
            ],
            vec![
                tr(language, "persist_addressbook").to_owned(),
                yes_no(language, view.persist_addressbook).to_owned(),
            ],
            vec![
                tr(language, "persist_netdb_interval").to_owned(),
                view.persist_netdb_interval_seconds.to_string(),
            ],
            vec![
                tr(language, "trust_enabled").to_owned(),
                yes_no(language, view.trust_enabled).to_owned(),
            ],
            vec![
                tr(language, "trust_hidden").to_owned(),
                yes_no(language, view.trust_hidden).to_owned(),
            ],
            vec![
                tr(language, "trust_routers").to_owned(),
                list(&view.trust_routers),
            ],
            vec![
                tr(language, "family").to_owned(),
                if view.family.is_empty() {
                    none.to_owned()
                } else {
                    view.family.clone()
                },
            ],
            vec![
                tr(language, "trust_family").to_owned(),
                if view.trust_family.is_empty() {
                    none.to_owned()
                } else {
                    view.trust_family.clone()
                },
            ],
            vec![
                tr(language, "notransit").to_owned(),
                yes_no(language, view.notransit).to_owned(),
            ],
            vec![
                tr(language, "max_transit_tunnels").to_owned(),
                view.max_transit_tunnels.to_string(),
            ],
            vec![
                tr(language, "config_path_configured").to_owned(),
                yes_no(language, view.config_path_configured).to_owned(),
            ],
            vec![tr(language, "port").to_owned(), view.port.to_string()],
            vec![
                tr(language, "ipv4").to_owned(),
                yes_no(language, view.ipv4).to_owned(),
            ],
            vec![
                tr(language, "ipv6").to_owned(),
                yes_no(language, view.ipv6).to_owned(),
            ],
            vec![
                tr(language, "console_language").to_owned(),
                format!("{} ({})", language.native_name, language.code),
            ],
            vec![
                tr(language, "console_theme").to_owned(),
                self.config.http_theme.clone(),
            ],
            vec![
                tr(language, "console_webroot").to_owned(),
                self.config.http_webroot.clone(),
            ],
            vec![
                tr(language, "console_hostname").to_owned(),
                self.config.http_hostname.clone(),
            ],
            vec![
                tr(language, "console_auth").to_owned(),
                yes_no(language, self.config.http_auth).to_owned(),
            ],
        ];
        let mut body = String::from("<p class=\"empty\">");
        body.push_str(&escape_html(tr(language, "config_note")));
        body.push_str("</p>");
        body.push_str(&table(language, &["name", "config"], rows));
        page(language, "config_heading", "config", base, dark, &body)
    }

    fn web_request_response(&mut self, request: &HttpRequest) -> Vec<u8> {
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
        let auth_header = console.auth_header.clone();
        let strict_host = console.strict_host;
        let hostname = console.hostname.clone();
        let webroot = console.webroot.clone();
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
        if strict_host {
            let supplied = request.header("Host").unwrap_or("");
            let host_only = if let Some(rest) = supplied.strip_prefix('[') {
                rest.split(']').next().unwrap_or("")
            } else {
                supplied.split(':').next().unwrap_or("")
            };
            if host_only.is_empty() || !host_only.eq_ignore_ascii_case(&hostname) {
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
        if let Some(expected) = &auth_header {
            let supplied = request.header("Authorization").unwrap_or("");
            if !constant_time_equal(supplied, expected) {
                return response(
                    401,
                    "Unauthorized",
                    "text/plain",
                    "WWW-Authenticate: Basic realm=\"Ghosts-I2P\"\r\n",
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
        let root = webroot.trim_end_matches('/');
        let route = if root.is_empty() {
            Some(path)
        } else if path == root {
            Some("/")
        } else {
            path.strip_prefix(root).filter(|rest| rest.starts_with('/'))
        };
        let normalized = route.map(|route| {
            let trimmed = route.trim_end_matches('/');
            if trimmed.is_empty() { "/" } else { trimmed }
        });
        let base = if root.is_empty() {
            "/".to_owned()
        } else {
            format!("{root}/")
        };
        let language = i18n::selected_language(&self.config.http_lang);
        let dark = self.config.http_theme == "dark";
        let mut log_filter = None;
        if normalized == Some("/logs") {
            let query = if request.url.has_query {
                request.url.query.as_str()
            } else {
                ""
            };
            match parse_logs_query(query) {
                Ok(filter) => log_filter = Some(filter),
                Err(()) => {
                    return response(
                        400,
                        "Bad Request",
                        "text/plain",
                        "",
                        "invalid log filter",
                        head_only,
                    );
                }
            }
        }
        let body = match normalized {
            Some("/") | Some("/status") => Some(self.dashboard_page(language, &base, dark)),
            Some("/tunnels") | Some("/services") => Some(self.tunnels_page(language, &base, dark)),
            Some("/peers") => Some(self.peers_page(language, &base, dark)),
            Some("/logs") => {
                let (limit, level) = log_filter.unwrap_or((128, None));
                Some(self.logs_page(language, &base, dark, limit, level.as_deref()))
            }
            Some("/config") => match config_view(&self.config, self.config_path.is_some()) {
                Ok(view) => Some(self.config_page(language, &base, dark, &view)),
                Err(_) => None,
            },
            _ => None,
        };
        match body {
            Some(body) => response(200, "OK", "text/html; charset=utf-8", "", &body, head_only),
            None if normalized == Some("/config") => response(
                500,
                "Internal Server Error",
                "text/plain",
                "",
                "configuration view unavailable",
                head_only,
            ),
            None => response(404, "Not Found", "text/plain", "", "not found", head_only),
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

fn parse_logs_query(query: &str) -> Result<(usize, Option<String>), ()> {
    let mut limit = 128usize;
    let mut level: Option<String> = None;
    if query.len() > 256 {
        return Err(());
    }
    for item in query.split('&').filter(|item| !item.is_empty()) {
        let (key, value) = item.split_once('=').ok_or(())?;
        match key {
            "limit" => {
                if value.is_empty()
                    || value.len() > 3
                    || !value.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err(());
                }
                let parsed = value.parse::<usize>().map_err(|_| ())?;
                if !(1..=MAX_WEB_LOG_ROWS).contains(&parsed) {
                    return Err(());
                }
                limit = parsed;
            }
            "level" => {
                if value.is_empty() {
                    level = None;
                } else if matches!(value, "debug" | "info" | "warn" | "error" | "critical") {
                    level = Some(value.to_owned());
                } else {
                    return Err(());
                }
            }
            _ => return Err(()),
        }
    }
    Ok((limit, level))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_helpers_escape_html_and_validate_log_queries() {
        assert_eq!(
            escape_html("<a href=\"x&y\">'z'</a>"),
            "&lt;a href=&quot;x&amp;y&quot;&gt;&#39;z&#39;&lt;/a&gt;"
        );
        assert_eq!(parse_logs_query(""), Ok((128, None)));
        assert_eq!(
            parse_logs_query("limit=5&level=warn"),
            Ok((5, Some("warn".to_owned())))
        );
        assert_eq!(
            parse_logs_query("level=info&limit=256"),
            Ok((256, Some("info".to_owned())))
        );
        assert_eq!(parse_logs_query("level="), Ok((128, None)));
        for invalid in [
            "limit=0",
            "limit=257",
            "limit=x",
            "limit",
            "level=trace",
            "limit=1&unknown=2",
        ] {
            assert_eq!(parse_logs_query(invalid), Err(()), "{invalid}");
        }
        assert_eq!(
            parse_logs_query(&format!("limit=1&level={}", "x".repeat(300))),
            Err(())
        );
    }
}
