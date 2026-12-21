//! Bounded BOB (Basic Open Bridge) text command engine.
//!
//! Mirrors the line protocol implemented by i2pd's `BOBCommandSession`:
//! nickname/key configuration, key generation/import/export, address lookup,
//! standard/SOCKS/HTTP tunnel start/stop and bounded status/list/help queries.
//! Socket and streaming integration is supplied by a [`BobBackend`].
use ghosts_i2p_core::encoding::{Limits, base64_decode, base64_decoded_len, base64_encode};
use ghosts_i2p_protocol::identity::{KeyRole, PrivateKeys};
use std::collections::BTreeMap;

pub const MAX_LINE: usize = 1024;
pub const MAX_OPTIONS: usize = 64;
pub const MAX_NICKNAME: usize = 64;
pub const VERSION: &str = "BOB 00.00.10";
pub const PING_TIMEOUT_MS: u64 = 8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelType {
    Standard,
    Socks,
    HttpProxy,
}
impl TunnelType {
    pub fn proxy_name(self) -> &'static str {
        match self {
            Self::Standard => "",
            Self::Socks => "SOCKS",
            Self::HttpProxy => "HTTPPROXY",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelStatus {
    pub nickname: String,
    pub in_host: String,
    pub in_port: u16,
    pub out_host: String,
    pub out_port: u16,
    pub quiet: bool,
    pub keys: bool,
    pub running: bool,
    pub starting: bool,
    pub proxy_type: String,
    pub proxy_started: bool,
}
impl TunnelStatus {
    fn status_line(&self) -> String {
        let host = |value: &str| {
            if value.is_empty() {
                "not_set".to_owned()
            } else {
                value.to_owned()
            }
        };
        let port = |value: u16| {
            if value == 0 {
                "not_set".to_owned()
            } else {
                value.to_string()
            }
        };
        format!(
            "DATA NICKNAME: {} STARTING: {} RUNNING: {} STOPPING: false KEYS: {} QUIET: {} INPORT: {} INHOST: {} OUTPORT: {} OUTHOST: {} PROXYTYPE: {} PROXYSTART: {}",
            self.nickname,
            self.starting,
            self.running,
            self.keys,
            self.quiet,
            port(self.in_port),
            host(&self.in_host),
            port(self.out_port),
            host(&self.out_host),
            self.proxy_type,
            self.proxy_started
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartRequest {
    pub nickname: String,
    pub keys: Vec<u8>,
    pub in_host: String,
    pub in_port: u16,
    pub out_host: String,
    pub out_port: u16,
    pub quiet: bool,
    pub options: BTreeMap<String, String>,
    pub tunnel_type: TunnelType,
}

pub trait BobBackend {
    /// Generate modern destination keys, returning (public identity bytes,
    /// 455-byte private key record).
    fn generate_keys(&mut self) -> Result<(Vec<u8>, Vec<u8>), String>;
    /// Resolve an I2P hostname/destination to full identity bytes. `local_only`
    /// restricts the lookup to locally known/netdb LeaseSets.
    fn lookup(&mut self, name: &str, local_only: bool) -> Result<Vec<u8>, String>;
    /// Send a streaming ping; returns the text after `OK `.
    fn ping(&mut self, name: &str) -> Result<String, String>;
    fn start(&mut self, request: &StartRequest) -> Result<(), String>;
    fn stop(&mut self, nickname: &str) -> Result<(), String>;
    fn remove(&mut self, nickname: &str) -> Result<(), String>;
    fn has_destination(&self, nickname: &str) -> bool;
    fn destination_status(&self, nickname: &str) -> Option<TunnelStatus>;
    fn destination_keys(&self, nickname: &str) -> Option<Vec<u8>>;
    fn statuses(&self) -> Vec<TunnelStatus>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BobReply {
    pub lines: Vec<String>,
    pub close: bool,
}

impl BobReply {
    fn ok(message: impl Into<String>) -> Self {
        let message = message.into();
        let line = if message.is_empty() {
            "OK".to_owned()
        } else {
            format!("OK {message}")
        };
        Self {
            lines: vec![line],
            close: false,
        }
    }
    fn error(message: &str) -> Self {
        Self {
            lines: vec![format!("ERROR {message}")],
            close: false,
        }
    }
}

fn encode_b64(bytes: &[u8]) -> Result<String, String> {
    let capacity = bytes
        .len()
        .checked_mul(2)
        .and_then(|v| v.checked_add(8))
        .ok_or("oversized")?;
    let mut out = vec![0u8; capacity];
    let n = base64_encode(
        bytes,
        &mut out,
        Limits {
            input: bytes.len(),
            output: capacity,
        },
    )
    .map_err(|_| "encode failed")?;
    out.truncate(n);
    String::from_utf8(out).map_err(|_| "encode failed".to_owned())
}

fn decode_b64_private(text: &str) -> Result<[u8; PrivateKeys::SERIALIZED_LEN], String> {
    let input = text.as_bytes();
    let limits = Limits {
        input: input.len(),
        output: PrivateKeys::SERIALIZED_LEN,
    };
    let len = base64_decoded_len(input, limits).map_err(|_| "invalid keys".to_owned())?;
    if len != PrivateKeys::SERIALIZED_LEN {
        return Err("invalid keys".to_owned());
    }
    let mut out = [0u8; PrivateKeys::SERIALIZED_LEN];
    let written = base64_decode(input, &mut out, limits).map_err(|_| "invalid keys".to_owned())?;
    if written != PrivateKeys::SERIALIZED_LEN {
        return Err("invalid keys".to_owned());
    }
    Ok(out)
}

pub struct BobSession {
    nickname: String,
    in_host: String,
    in_port: u16,
    out_host: String,
    out_port: u16,
    quiet: bool,
    keys: Option<[u8; PrivateKeys::SERIALIZED_LEN]>,
    options: BTreeMap<String, String>,
    tunnel_type: TunnelType,
    active: bool,
}
impl Drop for BobSession {
    fn drop(&mut self) {
        if let Some(keys) = self.keys.as_mut() {
            keys.fill(0);
        }
    }
}
impl Default for BobSession {
    fn default() -> Self {
        Self::new()
    }
}
impl BobSession {
    pub fn new() -> Self {
        Self {
            nickname: String::new(),
            in_host: String::new(),
            in_port: 0,
            out_host: String::new(),
            out_port: 0,
            quiet: false,
            keys: None,
            options: BTreeMap::new(),
            tunnel_type: TunnelType::Standard,
            active: false,
        }
    }
    /// Initial two-line greeting sent when a BOB command connection opens.
    pub fn banner() -> Vec<String> {
        vec![VERSION.to_owned(), "OK".to_owned()]
    }
    fn public_bytes(&self) -> Result<Vec<u8>, String> {
        let Some(keys) = self.keys else {
            return Err("keys are not set".to_owned());
        };
        let keys = PrivateKeys::from_bytes(KeyRole::Destination, &keys)
            .map_err(|_| "keys are not set".to_owned())?;
        Ok(keys.identity().to_bytes())
    }
    fn current_status(&self) -> TunnelStatus {
        TunnelStatus {
            nickname: self.nickname.clone(),
            in_host: self.in_host.clone(),
            in_port: self.in_port,
            out_host: self.out_host.clone(),
            out_port: self.out_port,
            quiet: self.quiet,
            keys: self.keys.is_some(),
            running: self.active,
            starting: false,
            proxy_type: String::new(),
            proxy_started: false,
        }
    }
    fn reset_name(&mut self) {
        self.nickname.clear();
        self.in_host.clear();
        self.in_port = 0;
        self.out_host.clear();
        self.out_port = 0;
        self.quiet = false;
        self.active = false;
        if let Some(keys) = self.keys.as_mut() {
            keys.fill(0);
        }
        self.keys = None;
        self.options.clear();
        self.tunnel_type = TunnelType::Standard;
    }
    pub fn nickname(&self) -> &str {
        &self.nickname
    }

    pub fn handle_line(&mut self, backend: &mut dyn BobBackend, line: &str) -> BobReply {
        if line.len() > MAX_LINE || !line.is_ascii() {
            return BobReply::error("invalid command");
        }
        let mut words = line.split_whitespace();
        let Some(command) = words.next() else {
            return BobReply::error("unknown command");
        };
        let operand = words.next().unwrap_or("");
        match command {
            "zap" => BobReply {
                lines: Vec::new(),
                close: true,
            },
            "quit" => BobReply {
                lines: vec!["OK Bye!".to_owned()],
                close: true,
            },
            "setnick" => self.setnick(backend, operand),
            "getnick" => self.getnick(backend, operand),
            "newkeys" => self.newkeys(backend, operand, words.next()),
            "setkeys" => self.setkeys(operand),
            "getkeys" => match self.keys {
                Some(keys) => match encode_b64(&keys) {
                    Ok(text) => BobReply::ok(text),
                    Err(message) => BobReply::error(&message),
                },
                None => BobReply::error("keys are not set"),
            },
            "getdest" => match self.public_bytes() {
                Ok(public) => match encode_b64(&public) {
                    Ok(text) => BobReply::ok(text),
                    Err(message) => BobReply::error(&message),
                },
                Err(message) => BobReply::error(&message),
            },
            "outhost" => self.set_host(operand, true),
            "inhost" => self.set_host(operand, false),
            "outport" => self.set_port(operand, true),
            "inport" => self.set_port(operand, false),
            "quiet" => self.quiet(operand),
            "option" => self.option(operand),
            "start" => self.start(backend),
            "stop" => self.stop(backend),
            "clear" => self.clear(backend),
            "lookup" => match self.lookup(backend, operand, false) {
                Ok(reply) => reply,
                Err(message) => BobReply::error(&message),
            },
            "lookuplocal" => match self.lookup(backend, operand, true) {
                Ok(reply) => reply,
                Err(message) => BobReply::error(&message),
            },
            "ping" => self.ping(backend, operand),
            "status" => self.status(backend, operand),
            "list" => self.list(backend),
            "settunneltype" => self.set_tunnel_type(operand),
            "help" => self.help(operand),
            _ => BobReply::error("unknown command"),
        }
    }
    fn setnick(&mut self, backend: &mut dyn BobBackend, operand: &str) -> BobReply {
        if operand.is_empty() {
            return BobReply::error("no nickname has been set");
        }
        if operand.len() > MAX_NICKNAME
            || !operand.is_ascii()
            || operand.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return BobReply::error("invalid nickname");
        }
        if backend.has_destination(operand) {
            return BobReply::error("tunnel is active");
        }
        self.nickname = operand.to_owned();
        BobReply::ok(format!("Nickname set to {}", self.nickname))
    }
    fn getnick(&mut self, backend: &mut dyn BobBackend, operand: &str) -> BobReply {
        if operand.is_empty() {
            return BobReply::error("no nickname has been set");
        }
        let Some(status) = backend.destination_status(operand) else {
            return BobReply::error("no nickname has been set");
        };
        let Some(keys) = backend.destination_keys(operand) else {
            return BobReply::error("no nickname has been set");
        };
        let Ok(keys): Result<[u8; PrivateKeys::SERIALIZED_LEN], _> = keys.try_into() else {
            return BobReply::error("no nickname has been set");
        };
        self.nickname = operand.to_owned();
        self.in_host = status.in_host;
        self.in_port = status.in_port;
        self.out_host = status.out_host;
        self.out_port = status.out_port;
        self.quiet = status.quiet;
        self.active = status.running || status.proxy_started;
        self.keys = Some(keys);
        self.tunnel_type = match status.proxy_type.to_ascii_uppercase().as_str() {
            "SOCKS" => TunnelType::Socks,
            "HTTPPROXY" => TunnelType::HttpProxy,
            _ => TunnelType::Standard,
        };
        BobReply::ok(format!("Nickname set to {}", self.nickname))
    }
    fn newkeys(
        &mut self,
        backend: &mut dyn BobBackend,
        operand: &str,
        crypto: Option<&str>,
    ) -> BobReply {
        if !operand.is_empty() && operand != "7" {
            return BobReply::error("unsupported signature type");
        }
        if let Some(crypto) = crypto
            && crypto != "4"
        {
            return BobReply::error("unsupported crypto type");
        }
        match backend.generate_keys() {
            Ok((public, private)) => {
                let Ok(keys) = private.try_into() else {
                    return BobReply::error("key generation failed");
                };
                self.keys = Some(keys);
                match encode_b64(&public) {
                    Ok(text) => BobReply::ok(text),
                    Err(message) => BobReply::error(&message),
                }
            }
            Err(message) => BobReply::error(&message),
        }
    }
    fn setkeys(&mut self, operand: &str) -> BobReply {
        if operand.is_empty() {
            return BobReply::error("invalid keys");
        }
        let Ok(keys) = decode_b64_private(operand) else {
            return BobReply::error("invalid keys");
        };
        let Ok(parsed) = PrivateKeys::from_bytes(KeyRole::Destination, &keys) else {
            return BobReply::error("invalid keys");
        };
        let public = parsed.identity().to_bytes();
        self.keys = Some(keys);
        match encode_b64(&public) {
            Ok(text) => BobReply::ok(text),
            Err(message) => BobReply::error(&message),
        }
    }
    fn set_host(&mut self, operand: &str, outbound: bool) -> BobReply {
        if operand.is_empty() {
            return BobReply::error(if outbound {
                "empty outhost"
            } else {
                "empty inhost"
            });
        }
        if operand.len() > 128
            || !operand.is_ascii()
            || operand.bytes().any(|b| b <= 0x20 || b == 0x7f)
        {
            return BobReply::error("invalid host");
        }
        if outbound {
            self.out_host = operand.to_owned();
            BobReply::ok("outhost set")
        } else {
            self.in_host = operand.to_owned();
            BobReply::ok("inhost set")
        }
    }
    fn set_port(&mut self, operand: &str, outbound: bool) -> BobReply {
        if operand.is_empty() {
            return BobReply::error(if outbound {
                "empty outport"
            } else {
                "empty inport"
            });
        }
        let Ok(port) = operand.parse::<u16>() else {
            return BobReply::error("port out of range");
        };
        if outbound {
            self.out_port = port;
            BobReply::ok("outbound port set")
        } else {
            self.in_port = port;
            BobReply::ok("inbound port set")
        }
    }
    fn quiet(&mut self, operand: &str) -> BobReply {
        if self.nickname.is_empty() {
            return BobReply::error("no nickname has been set");
        }
        if self.active {
            return BobReply::error("tunnel is active");
        }
        self.quiet = match operand.to_ascii_lowercase().as_str() {
            "" | "true" => true,
            "false" => false,
            _ => return BobReply::error("invalid quiet value"),
        };
        BobReply::ok("Quiet set")
    }
    fn option(&mut self, operand: &str) -> BobReply {
        let Some((key, value)) = operand.split_once('=') else {
            return BobReply::error("malformed");
        };
        if key.is_empty()
            || key.len() > 64
            || value.len() > 512
            || !key.is_ascii()
            || !value.is_ascii()
            || key.bytes().any(|b| b < 0x21 || b == 0x7f)
            || value.bytes().any(|b| b < 0x21 || b == 0x7f)
            || self.options.len() >= MAX_OPTIONS
        {
            return BobReply::error("malformed");
        }
        self.options.insert(key.to_owned(), value.to_owned());
        BobReply::ok(format!("option {key} set to {value}"))
    }
    fn start(&mut self, backend: &mut dyn BobBackend) -> BobReply {
        if self.active {
            return BobReply::error("tunnel is active");
        }
        if self.keys.is_none() {
            return BobReply::error("Keys must be set.");
        }
        if self.in_port == 0 && (self.out_host.is_empty() || self.out_port == 0) {
            return BobReply::error("(inhost):inport or outhost:outport must be set.");
        }
        if !self.in_host.is_empty() && self.in_host.parse::<std::net::Ipv4Addr>().is_err() {
            return BobReply::error("inhost must be a valid IPv4 address.");
        }
        if !self.out_host.is_empty() && self.out_host.parse::<std::net::Ipv4Addr>().is_err() {
            return BobReply::error("outhost must be a IPv4 address.");
        }
        if self.nickname.is_empty() {
            return BobReply::error("no nickname has been set");
        }
        let Some(keys) = self.keys else {
            return BobReply::error("Keys must be set.");
        };
        let request = StartRequest {
            nickname: self.nickname.clone(),
            keys: keys.to_vec(),
            in_host: self.in_host.clone(),
            in_port: self.in_port,
            out_host: self.out_host.clone(),
            out_port: self.out_port,
            quiet: self.quiet,
            options: self.options.clone(),
            tunnel_type: self.tunnel_type,
        };
        match backend.start(&request) {
            Ok(()) => {
                self.active = true;
                BobReply::ok("Tunnel starting")
            }
            Err(message) => BobReply::error(&message),
        }
    }
    fn stop(&mut self, backend: &mut dyn BobBackend) -> BobReply {
        if !self.active {
            return BobReply::error("tunnel is inactive");
        }
        match backend.stop(&self.nickname) {
            Ok(()) => {
                self.active = false;
                BobReply::ok("Tunnel stopping")
            }
            Err(message) => BobReply::error(&message),
        }
    }
    fn clear(&mut self, backend: &mut dyn BobBackend) -> BobReply {
        if !self.nickname.is_empty() {
            let _ = backend.remove(&self.nickname);
        }
        self.reset_name();
        BobReply::ok("cleared")
    }
    fn lookup(
        &mut self,
        backend: &mut dyn BobBackend,
        operand: &str,
        local_only: bool,
    ) -> Result<BobReply, String> {
        if operand.is_empty() {
            return Ok(BobReply::error("empty lookup address"));
        }
        let identity = backend.lookup(operand, local_only)?;
        let encoded = encode_b64(&identity)?;
        Ok(BobReply::ok(encoded))
    }
    fn ping(&mut self, backend: &mut dyn BobBackend, operand: &str) -> BobReply {
        if operand.is_empty() {
            return BobReply::error("empty ping address");
        }
        match backend.ping(operand) {
            Ok(message) => BobReply::ok(message),
            Err(message) => BobReply::error(&message),
        }
    }
    fn status(&self, backend: &mut dyn BobBackend, operand: &str) -> BobReply {
        if let Some(status) = backend.destination_status(operand) {
            return BobReply::ok(status.status_line());
        }
        if !operand.is_empty() && self.nickname == operand {
            return BobReply::ok(self.current_status().status_line());
        }
        BobReply::error("no nickname has been set")
    }
    fn list(&self, backend: &mut dyn BobBackend) -> BobReply {
        let mut lines = Vec::new();
        let mut found_current = false;
        for status in backend.statuses() {
            if status.nickname == self.nickname {
                found_current = true;
            }
            lines.push(status.status_line());
        }
        if !found_current && !self.nickname.is_empty() {
            lines.push(self.current_status().status_line());
        }
        lines.push("OK Listing done".to_owned());
        BobReply {
            lines,
            close: false,
        }
    }
    fn set_tunnel_type(&mut self, operand: &str) -> BobReply {
        match operand {
            "socks" => {
                self.tunnel_type = TunnelType::Socks;
                BobReply::ok("tunnel type set to SOCKS")
            }
            "httpproxy" => {
                self.tunnel_type = TunnelType::HttpProxy;
                BobReply::ok("tunnel type set to HTTP proxy")
            }
            _ => {
                self.tunnel_type = TunnelType::Standard;
                BobReply::error("no tunnel type has been set")
            }
        }
    }
    fn help(&self, operand: &str) -> BobReply {
        let entries = [
            ("zap", "zap - Shuts down BOB."),
            ("quit", "quit - Quits this session with BOB."),
            ("start", "start - Starts the current nicknamed tunnel."),
            ("stop", "stop - Stops the current nicknamed tunnel."),
            ("setnick", "setnick <NICKNAME> - Creates a new nickname."),
            (
                "getnick",
                "getnick <TUNNELNAME> - Sets the nickname from the database.",
            ),
            (
                "newkeys",
                "newkeys - Generate a new keypair for the current nickname.",
            ),
            (
                "getkeys",
                "getkeys - Return the keypair for the current nickname.",
            ),
            (
                "setkeys",
                "setkeys <BASE64_KEYPAIR> - Sets the keypair for the current nickname.",
            ),
            (
                "getdest",
                "getdest - Return the destination for the current nickname.",
            ),
            (
                "outhost",
                "outhost <HOSTNAME|IP> - Set the outhound hostname or IP.",
            ),
            (
                "outport",
                "outport <PORT_NUMBER> - Set the outbound port that nickname contacts.",
            ),
            (
                "inhost",
                "inhost <HOSTNAME|IP> - Set the inbound hostname or IP.",
            ),
            (
                "inport",
                "inport <PORT_NUMBER> - Set the inbound port number nickname listens on.",
            ),
            (
                "quiet",
                "quiet <True|False> - Whether to send the incoming destination.",
            ),
            (
                "lookup",
                "lookup <I2P_HOSTNAME> - Look up an I2P hostname in the network.",
            ),
            (
                "lookuplocal",
                "lookuplocal <I2P_HOSTNAME> - Look up an I2P hostname in local netDb only.",
            ),
            (
                "clear",
                "clear - Clear the current nickname out of the list.",
            ),
            ("list", "list - List all tunnels."),
            (
                "option",
                "option <KEY>=<VALUE> - Set an option. NOTE: Don't use any spaces.",
            ),
            (
                "status",
                "status <NICKNAME> - Display status of a nicknamed tunnel.",
            ),
            (
                "settunneltype",
                "settunneltype <socks|httpproxy> - Sets socks or http proxy tunnel type.",
            ),
            (
                "ping",
                "ping <I2P_HOSTNAME> - Send ping to I2P Hostname. Responds with pong or timeout.",
            ),
            ("help", "help <COMMAND> - Get help on a command."),
        ];
        if operand.is_empty() {
            let mut names: Vec<&str> = entries.iter().map(|(name, _)| *name).collect();
            names.sort_unstable();
            return BobReply::ok(format!("COMMANDS: {}", names.join(" ")));
        }
        match entries.iter().find(|(name, _)| *name == operand) {
            Some((_, help)) => BobReply::ok(*help),
            None => BobReply::error("No such command"),
        }
    }
}

/// Minimal in-memory backend useful for offline BOB protocol tests and embedding.
pub struct MemoryBobBackend {
    pub known_addresses: BTreeMap<String, Vec<u8>>,
    destinations: BTreeMap<String, MemoryDestination>,
}
struct MemoryDestination {
    keys: Vec<u8>,
    status: TunnelStatus,
}
impl MemoryBobBackend {
    pub fn new() -> Self {
        Self {
            known_addresses: BTreeMap::new(),
            destinations: BTreeMap::new(),
        }
    }
    pub fn known_addresses_mut(&mut self) -> &mut BTreeMap<String, Vec<u8>> {
        &mut self.known_addresses
    }
}
impl Default for MemoryBobBackend {
    fn default() -> Self {
        Self::new()
    }
}
impl BobBackend for MemoryBobBackend {
    fn generate_keys(&mut self) -> Result<(Vec<u8>, Vec<u8>), String> {
        let keys =
            PrivateKeys::generate(KeyRole::Destination).map_err(|_| "key generation failed")?;
        let public = keys.identity().to_bytes();
        let mut secret = [0u8; PrivateKeys::SERIALIZED_LEN];
        keys.write_secret(&mut secret);
        Ok((public, secret.to_vec()))
    }
    fn lookup(&mut self, name: &str, local_only: bool) -> Result<Vec<u8>, String> {
        if let Some(identity) = self.known_addresses.get(name) {
            return Ok(identity.clone());
        }
        Err(if local_only {
            "Local LeaseSet Not found".to_owned()
        } else {
            "Address Not found".to_owned()
        })
    }
    fn ping(&mut self, name: &str) -> Result<String, String> {
        if self.known_addresses.contains_key(name) {
            Ok("pong: time=0 ms".to_owned())
        } else {
            Err("Address Not found".to_owned())
        }
    }
    fn start(&mut self, request: &StartRequest) -> Result<(), String> {
        let keys = PrivateKeys::from_bytes(KeyRole::Destination, &request.keys)
            .map_err(|_| "invalid keys".to_owned())?;
        let public = keys.identity().to_bytes();
        if self
            .destinations
            .get(&request.nickname)
            .is_some_and(|existing| {
                PrivateKeys::from_bytes(KeyRole::Destination, &existing.keys)
                    .map(|keys| keys.identity().to_bytes() != public)
                    .unwrap_or(true)
            })
        {
            return Err("Nickname already exists with different keys".to_owned());
        }
        let proxy = request.tunnel_type.proxy_name().to_owned();
        self.destinations.insert(
            request.nickname.clone(),
            MemoryDestination {
                keys: request.keys.clone(),
                status: TunnelStatus {
                    nickname: request.nickname.clone(),
                    in_host: request.in_host.clone(),
                    in_port: request.in_port,
                    out_host: request.out_host.clone(),
                    out_port: request.out_port,
                    quiet: request.quiet,
                    keys: true,
                    running: proxy.is_empty(),
                    starting: !proxy.is_empty(),
                    proxy_started: !proxy.is_empty(),
                    proxy_type: proxy,
                },
            },
        );
        Ok(())
    }
    fn stop(&mut self, nickname: &str) -> Result<(), String> {
        let Some(dest) = self.destinations.get_mut(nickname) else {
            return Err("tunnel not found".to_owned());
        };
        dest.status.running = false;
        dest.status.proxy_started = false;
        Ok(())
    }
    fn remove(&mut self, nickname: &str) -> Result<(), String> {
        self.destinations.remove(nickname);
        Ok(())
    }
    fn has_destination(&self, nickname: &str) -> bool {
        self.destinations.contains_key(nickname)
    }
    fn destination_status(&self, nickname: &str) -> Option<TunnelStatus> {
        self.destinations
            .get(nickname)
            .map(|dest| dest.status.clone())
    }
    fn destination_keys(&self, nickname: &str) -> Option<Vec<u8>> {
        self.destinations
            .get(nickname)
            .map(|dest| dest.keys.clone())
    }
    fn statuses(&self) -> Vec<TunnelStatus> {
        self.destinations
            .values()
            .map(|dest| dest.status.clone())
            .collect()
    }
}
