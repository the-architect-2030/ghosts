//! Bounded HTTP routing for the i2pd-compatible torrent service: JSON-RPC
//! POST endpoints with optional Basic authentication, CORS/OPTIONS handling and
//! static web UI file serving rooted under the configured web directory. This
//! module is transport-agnostic and operates on already-parsed HTTP requests.
use crate::torrent_rpc::{TorrentRpcHandler, base64_standard_encode};
use ghosts_i2p_core::http::Request as HttpRequest;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MAX_TUNNELS: usize = 128;
pub const MAX_WEB_FILE_SIZE: u64 = 4 * 1024 * 1024;
pub const MAX_WEB_PATH: usize = 512;
pub const SERVER_RPC: &str = "i2pd torrents RPC";
pub const SERVER_WEB: &str = "i2pd torrents web";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorrentHttpError {
    DuplicatePath,
    InvalidAuth,
    Limit,
}
impl std::fmt::Display for TorrentHttpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "torrent http: {self:?}")
    }
}
impl std::error::Error for TorrentHttpError {}

/// HTTP response produced by the torrent router, independent of transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorrentHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
impl TorrentHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
    /// Serialize a complete HTTP/1.1 response with `Content-Length` framing.
    pub fn to_http_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.body.len() + 256);
        out.extend_from_slice(
            format!(
                "HTTP/1.1 {} {}\r\n",
                self.status,
                reason_phrase(self.status)
            )
            .as_bytes(),
        );
        for (name, value) in &self.headers {
            if !name.eq_ignore_ascii_case("content-length") {
                out.extend_from_slice(name.as_bytes());
                out.extend_from_slice(b": ");
                out.extend_from_slice(value.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", self.body.len()).as_bytes());
        out.extend_from_slice(&self.body);
        out
    }
}

pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "Unknown Status",
    }
}

/// Build RFC 7617 Basic credentials value (`Basic <standard-base64>`).
pub fn basic_auth_header(user: &str, pass: &str) -> String {
    format!(
        "Basic {}",
        base64_standard_encode(format!("{user}:{pass}").as_bytes())
    )
}

fn auth_matches(expected: &str, provided: Option<&str>) -> bool {
    let Some(provided) = provided else {
        return false;
    };
    let left = expected.as_bytes();
    let right = provided.as_bytes();
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn response(status: u16, headers: Vec<(String, String)>, body: Vec<u8>) -> TorrentHttpResponse {
    TorrentHttpResponse {
        status,
        headers,
        body,
    }
}

fn cors_headers(server: &str) -> Vec<(String, String)> {
    vec![
        ("Server".to_owned(), server.to_owned()),
        ("Access-Control-Allow-Origin".to_owned(), "*".to_owned()),
        (
            "Access-Control-Allow-Headers".to_owned(),
            "Content-Type, Authorization".to_owned(),
        ),
    ]
}

fn rpc_response(status: u16, body: Vec<u8>, content_type: Option<&str>) -> TorrentHttpResponse {
    let mut headers = cors_headers(SERVER_RPC);
    if let Some(content_type) = content_type {
        headers.push(("Content-Type".to_owned(), content_type.to_owned()));
    }
    response(status, headers, body)
}

fn options_response() -> TorrentHttpResponse {
    let mut headers = cors_headers(SERVER_RPC);
    headers.push((
        "Access-Control-Allow-Methods".to_owned(),
        "GET, POST, OPTIONS".to_owned(),
    ));
    response(204, headers, Vec::new())
}

fn unauthorized_response() -> TorrentHttpResponse {
    response(
        401,
        vec![
            ("Server".to_owned(), SERVER_RPC.to_owned()),
            (
                "WWW-Authenticate".to_owned(),
                "Basic realm=\"i2pd torrents RPC\"".to_owned(),
            ),
        ],
        Vec::new(),
    )
}

fn web_content_type(relative: &str) -> Option<&'static str> {
    let extension = Path::new(relative)
        .extension()
        .and_then(|value| value.to_str())
        .map(str::to_ascii_lowercase);
    match extension.as_deref() {
        Some("html" | "htm") => Some("text/html; charset=utf-8"),
        Some("css") => Some("text/css; charset=utf-8"),
        Some("txt") => Some("text/plain; charset=utf-8"),
        Some("js") => Some("application/javascript; charset=utf-8"),
        Some("json") => Some("application/json; charset=utf-8"),
        Some("xml") => Some("application/xml; charset=utf-8"),
        Some("jpg" | "jpe" | "jpeg") => Some("image/jpeg"),
        Some("png") => Some("image/png"),
        Some("gif") => Some("image/gif"),
        Some("tif" | "tiff") => Some("image/tiff"),
        Some("bmp") => Some("image/bmp"),
        Some("ico") => Some("image/vnd.microsoft.icon"),
        Some("svg" | "svgz") => Some("image/svg+xml"),
        Some("flv") => Some("video/x-flv"),
        Some("swf") => Some("application/x-shockwave-flash"),
        _ => None,
    }
}

fn valid_relative_web_path(relative: &str) -> bool {
    if relative.len() > MAX_WEB_PATH || relative.contains('\\') {
        return false;
    }
    relative.split('/').all(|component| {
        !component.is_empty()
            && component != "."
            && component != ".."
            && !component.chars().any(char::is_control)
    })
}

struct TorrentHttpTunnel {
    prefix: String,
    rpc_path: String,
    auth: Option<String>,
    web_enabled: bool,
    handler: TorrentRpcHandler,
}

/// Multi-tunnel HTTP router matching i2pd's torrent RPC server layout:
/// API endpoints are `/[<rpcpath>/]rpc` (and trailing slash), web UI paths are
/// `/[<rpcpath>/]web/...`, and each tunnel owns an independent RPC handler.
pub struct TorrentHttpRouter {
    web_root: Option<PathBuf>,
    tunnels: Vec<TorrentHttpTunnel>,
}
impl TorrentHttpRouter {
    pub fn new(web_root: Option<PathBuf>) -> Self {
        Self {
            web_root,
            tunnels: Vec::new(),
        }
    }
    pub fn tunnel_count(&self) -> usize {
        self.tunnels.len()
    }
    pub fn handler(&self, index: usize) -> Option<&TorrentRpcHandler> {
        self.tunnels.get(index).map(|tunnel| &tunnel.handler)
    }
    pub fn handler_mut(&mut self, index: usize) -> Option<&mut TorrentRpcHandler> {
        self.tunnels
            .get_mut(index)
            .map(|tunnel| &mut tunnel.handler)
    }
    pub fn add_tunnel(
        &mut self,
        prefix: &str,
        handler: TorrentRpcHandler,
        auth: Option<(&str, &str)>,
        web_enabled: bool,
    ) -> Result<(), TorrentHttpError> {
        if self.tunnels.len() >= MAX_TUNNELS {
            return Err(TorrentHttpError::Limit);
        }
        let rpc_path = if prefix.is_empty() {
            "/rpc".to_owned()
        } else {
            format!("/{prefix}/rpc")
        };
        if self
            .tunnels
            .iter()
            .any(|tunnel| tunnel.rpc_path == rpc_path)
        {
            return Err(TorrentHttpError::DuplicatePath);
        }
        let auth = match auth {
            Some((user, pass)) => {
                if user.is_empty()
                    || pass.is_empty()
                    || user.len() > 256
                    || pass.len() > 256
                    || user.contains(':')
                    || user.chars().any(char::is_control)
                    || pass.chars().any(char::is_control)
                {
                    return Err(TorrentHttpError::InvalidAuth);
                }
                Some(basic_auth_header(user, pass))
            }
            None => None,
        };
        self.tunnels.push(TorrentHttpTunnel {
            prefix: prefix.to_owned(),
            rpc_path,
            auth,
            web_enabled,
            handler,
        });
        Ok(())
    }
    /// Handle a parsed HTTP request and optional already-read body bytes.
    pub fn handle(&mut self, request: &HttpRequest, body: &[u8]) -> TorrentHttpResponse {
        match request.method.as_str() {
            "OPTIONS" => options_response(),
            "POST" => self.handle_post(request, body),
            "GET" => self.handle_web(request),
            _ => rpc_response(405, Vec::new(), Some("text/plain")),
        }
    }
    fn handle_post(&mut self, request: &HttpRequest, body: &[u8]) -> TorrentHttpResponse {
        let index = self.tunnels.iter().position(|tunnel| {
            request.uri == tunnel.rpc_path
                || request.uri.strip_prefix(&tunnel.rpc_path) == Some("/")
        });
        let Some(index) = index else {
            return rpc_response(404, Vec::new(), Some("text/plain"));
        };
        let tunnel = &self.tunnels[index];
        if let Some(expected) = &tunnel.auth
            && !auth_matches(expected, request.header("Authorization"))
        {
            return unauthorized_response();
        }
        let content_type = request.header("Content-Type").unwrap_or("");
        if !content_type.starts_with("application/json")
            && content_type != "application/x-www-form-urlencoded"
        {
            return rpc_response(204, Vec::new(), Some("text/plain"));
        }
        let response_body = self.tunnels[index]
            .handler
            .handle_request(body)
            .into_bytes();
        rpc_response(200, response_body, Some("application/json; charset=UTF-8"))
    }
    fn handle_web(&self, request: &HttpRequest) -> TorrentHttpResponse {
        let path = request.url.path.as_str();
        let mut matched: Option<(usize, &str, usize)> = None;
        for (index, tunnel) in self.tunnels.iter().enumerate() {
            let base = if tunnel.prefix.is_empty() {
                "/web".to_owned()
            } else {
                format!("/{}/web", tunnel.prefix)
            };
            let relative = if path == base {
                Some("")
            } else if let Some(rest) = path.strip_prefix(&base)
                && let Some(relative) = rest.strip_prefix('/')
            {
                Some(relative)
            } else {
                None
            };
            if let Some(relative) = relative
                && matched.is_none_or(|(_, _, length)| base.len() > length)
            {
                matched = Some((index, relative, base.len()));
            }
        }
        let Some((index, relative, _)) = matched else {
            return rpc_response(403, Vec::new(), Some("text/plain"));
        };
        if !self.tunnels[index].web_enabled {
            return rpc_response(403, Vec::new(), Some("text/plain"));
        }
        let relative = if relative.is_empty() {
            "index.html"
        } else {
            relative
        };
        if !valid_relative_web_path(relative) {
            return rpc_response(403, Vec::new(), Some("text/plain"));
        }
        let Some(web_root) = &self.web_root else {
            return rpc_response(404, Vec::new(), Some("text/plain"));
        };
        let Ok(root) = fs::canonicalize(web_root) else {
            return rpc_response(404, Vec::new(), Some("text/plain"));
        };
        let candidate = root.join(relative);
        let resolved = match fs::canonicalize(&candidate) {
            Ok(resolved) => resolved,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return rpc_response(404, Vec::new(), Some("text/plain"));
            }
            Err(_) => return rpc_response(500, Vec::new(), Some("text/plain")),
        };
        if !resolved.starts_with(&root) {
            return rpc_response(403, Vec::new(), Some("text/plain"));
        }
        let Ok(metadata) = fs::metadata(&resolved) else {
            return rpc_response(404, Vec::new(), Some("text/plain"));
        };
        if !metadata.is_file() {
            return rpc_response(404, Vec::new(), Some("text/plain"));
        }
        if metadata.len() > MAX_WEB_FILE_SIZE {
            return rpc_response(413, Vec::new(), Some("text/plain"));
        }
        let Ok(file) = fs::File::open(&resolved) else {
            return rpc_response(500, Vec::new(), Some("text/plain"));
        };
        let mut body = Vec::with_capacity(metadata.len() as usize);
        if file
            .take(MAX_WEB_FILE_SIZE + 1)
            .read_to_end(&mut body)
            .is_err()
        {
            return rpc_response(500, Vec::new(), Some("text/plain"));
        }
        if body.len() as u64 > MAX_WEB_FILE_SIZE {
            return rpc_response(413, Vec::new(), Some("text/plain"));
        }
        let mut headers = vec![("Server".to_owned(), SERVER_WEB.to_owned())];
        if let Some(content_type) = web_content_type(relative) {
            headers.push(("Content-Type".to_owned(), content_type.to_owned()));
        }
        response(200, headers, body)
    }
}
