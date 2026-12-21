//! Bounded UPnP IGD discovery, XML/SOAP parsing, and mapping lifecycle.
//! Reference: `daemon/UPnP.cpp` (behavior replaced with a pure-Rust state
//! machine; no miniupnpc). Only private/link-local gateway addresses are
//! accepted and LOCATION must point at the SSDP responder (SSRF guard).
use super::{NatError, PortProtocol, is_private_gateway_ip, validate_port};
use ghosts_i2p_core::http::{HttpLimits, Response, Url};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

pub const MAX_SSDP_PACKET: usize = 8 * 1024;
pub const MAX_DESCRIPTION: usize = 64 * 1024;
pub const MAX_SOAP_RESPONSE: usize = 64 * 1024;
pub const MAX_MAPPING_LEASE_SECS: u32 = 7 * 24 * 3600;
pub const MAX_REDIRECTS: usize = 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpStatus(pub u16);
impl std::fmt::Display for HttpStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpnpLocation {
    pub host: IpAddr,
    pub port: u16,
    pub path: String,
}
impl UpnpLocation {
    pub fn request_target(&self) -> &str {
        &self.path
    }
}

/// Validates an SSDP LOCATION URL: HTTP only, numeric private IP equal to the
/// SSDP source address, no credentials/fragment, bounded path.
pub fn validate_location(location: &str, source: IpAddr) -> Result<UpnpLocation, NatError> {
    if location.is_empty()
        || location.len() > 512
        || location.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(NatError::Bounded);
    }
    let mut url = Url::default();
    if !url.parse(location) {
        return Err(NatError::Malformed);
    }
    if !url.schema.eq_ignore_ascii_case("http")
        || !url.user.is_empty()
        || !url.pass.is_empty()
        || !url.frag.is_empty()
        || url.host.is_empty()
    {
        return Err(NatError::Malformed);
    }
    let host: IpAddr = url.host.parse().map_err(|_| NatError::Malformed)?;
    if host != source {
        return Err(NatError::HostMismatch);
    }
    if !is_private_gateway_ip(host) {
        return Err(NatError::NotPrivateGateway);
    }
    let port = if url.port == 0 { 80 } else { url.port };
    validate_port(port)?;
    let path = if url.has_query {
        format!("{}?{}", url.path, url.query)
    } else if url.path.is_empty() {
        "/".to_owned()
    } else {
        url.path.clone()
    };
    if path.len() > 512 || !path.starts_with('/') || path.contains("..") {
        return Err(NatError::Malformed);
    }
    Ok(UpnpLocation { host, port, path })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsdpResponse {
    pub location: UpnpLocation,
    pub st: String,
    pub usn: String,
}

/// Parses one bounded SSDP M-SEARCH response.
pub fn parse_ssdp_response(packet: &[u8], source: IpAddr) -> Result<SsdpResponse, NatError> {
    if packet.len() > MAX_SSDP_PACKET || packet.len() < 20 {
        return Err(NatError::Bounded);
    }
    let text = std::str::from_utf8(packet).map_err(|_| NatError::Malformed)?;
    let header_end = text.find("\r\n\r\n").ok_or(NatError::Malformed)?;
    let mut lines = text[..header_end].split("\r\n");
    let status = lines.next().ok_or(NatError::Malformed)?;
    let mut parts = status.split_whitespace();
    let version = parts.next().ok_or(NatError::Malformed)?;
    let code = parts.next().ok_or(NatError::Malformed)?;
    if !(version == "HTTP/1.1" || version == "HTTP/1.0") || code != "200" {
        return Err(NatError::Malformed);
    }
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(NatError::Malformed);
        }
        let (name, value) = line.split_once(':').ok_or(NatError::Malformed)?;
        let name = name.trim().to_ascii_lowercase();
        if name.is_empty() || name.len() > 64 || headers.len() >= 32 || headers.contains_key(&name)
        {
            return Err(NatError::Bounded);
        }
        headers.insert(name, value.trim());
    }
    let st = headers.get("st").ok_or(NatError::Malformed)?;
    if !(st.contains("InternetGatewayDevice") || st.contains("WANIPConnection")) {
        return Err(NatError::Unsupported);
    }
    let usn = headers.get("usn").ok_or(NatError::Malformed)?;
    if usn.is_empty() || usn.len() > 256 {
        return Err(NatError::Bounded);
    }
    let location = validate_location(headers.get("location").ok_or(NatError::Malformed)?, source)?;
    Ok(SsdpResponse {
        location,
        st: (*st).to_owned(),
        usn: (*usn).to_owned(),
    })
}

/// Builds a bounded SSDP search request for an IGD device/service.
/// Discover a private UPnP IGD by sending one bounded SSDP M-SEARCH and
/// accepting only a validated response from a private gateway address.
pub fn discover_upnp(timeout: Duration) -> Result<(IpAddr, Vec<u8>), NatError> {
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|_| NatError::Transport)?;
    socket
        .set_write_timeout(Some(timeout))
        .map_err(|_| NatError::Transport)?;
    let search = build_ssdp_search("urn:schemas-upnp-org:device:InternetGatewayDevice:2")?;
    socket
        .send_to(
            &search,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900),
        )
        .map_err(|_| NatError::GatewayUnavailable)?;
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(NatError::GatewayUnavailable);
        }
        socket
            .set_read_timeout(Some(remaining))
            .map_err(|_| NatError::Transport)?;
        let mut buffer = [0u8; MAX_SSDP_PACKET + 1];
        match socket.recv_from(&mut buffer) {
            Ok((n, source)) if n <= MAX_SSDP_PACKET => {
                if parse_ssdp_response(&buffer[..n], source.ip()).is_ok() {
                    return Ok((source.ip(), buffer[..n].to_vec()));
                }
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(NatError::GatewayUnavailable);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(NatError::Transport),
        }
    }
}

pub fn build_ssdp_search(search_target: &str) -> Result<Vec<u8>, NatError> {
    if search_target.is_empty()
        || search_target.len() > 128
        || search_target.bytes().any(|b| !b.is_ascii_graphic())
    {
        return Err(NatError::Malformed);
    }
    Ok(format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {search_target}\r\n\r\n"
    )
    .into_bytes())
}

/// Minimal XML DOM node. Parsing is bounded and rejects DTD/ENTITY input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlNode {
    pub name: String,
    pub attributes: Vec<(String, String)>,
    pub text: String,
    pub children: Vec<XmlNode>,
}
impl XmlNode {
    pub fn local_name(&self) -> &str {
        self.name.rsplit(':').next().unwrap_or(&self.name)
    }
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    pub fn find_text(&self, local: &str) -> Option<&str> {
        if self.local_name().eq_ignore_ascii_case(local) && !self.text.trim().is_empty() {
            return Some(self.text.trim());
        }
        for child in &self.children {
            if let Some(text) = child.find_text(local) {
                return Some(text);
            }
        }
        None
    }
    pub fn find_all<'a>(&'a self, local: &str, out: &mut Vec<&'a XmlNode>) {
        if self.local_name().eq_ignore_ascii_case(local) {
            out.push(self);
        }
        for child in &self.children {
            child.find_all(local, out);
        }
    }
    fn find_first(&self, local: &str) -> Option<&XmlNode> {
        if self.local_name().eq_ignore_ascii_case(local) {
            return Some(self);
        }
        for child in &self.children {
            if let Some(found) = child.find_first(local) {
                return Some(found);
            }
        }
        None
    }
}

const MAX_XML_DEPTH: usize = 16;
const MAX_XML_ELEMENTS: usize = 512;

fn decode_entities(text: &str) -> Result<String, NatError> {
    if !text.contains('&') {
        return Ok(text.to_owned());
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos + 1..];
        let end = tail.find(';').ok_or(NatError::Malformed)?;
        let entity = &tail[..end];
        let decoded = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                let value =
                    u32::from_str_radix(&entity[2..], 16).map_err(|_| NatError::Malformed)?;
                char::from_u32(value).ok_or(NatError::Malformed)?
            }
            _ if entity.starts_with('#') => {
                let value = entity[1..]
                    .parse::<u32>()
                    .map_err(|_| NatError::Malformed)?;
                char::from_u32(value).ok_or(NatError::Malformed)?
            }
            _ => return Err(NatError::Malformed),
        };
        out.push(decoded);
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

fn parse_xml_impl(input: &str) -> Result<XmlNode, NatError> {
    if input.is_empty() || input.len() > MAX_DESCRIPTION {
        return Err(NatError::Bounded);
    }
    let upper = input.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") || upper.contains("<!ELEMENT") {
        return Err(NatError::Malformed);
    }
    let mut stack: Vec<XmlNode> = Vec::new();
    let mut root: Option<XmlNode> = None;
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut elements = 0usize;
    let mut text_buffer = String::new();
    let flush_text = |stack: &mut Vec<XmlNode>, buffer: &mut String| -> Result<(), NatError> {
        if !buffer.is_empty() {
            if let Some(node) = stack.last_mut() {
                node.text.push_str(&decode_entities(buffer)?);
            } else if !buffer.trim().is_empty() {
                return Err(NatError::Malformed);
            }
            buffer.clear();
        }
        Ok(())
    };
    while pos < bytes.len() {
        if bytes[pos] == b'<' {
            flush_text(&mut stack, &mut text_buffer)?;
            if input[pos..].starts_with("<?") {
                let end = input[pos..].find("?>").ok_or(NatError::Malformed)? + pos + 2;
                pos = end;
                continue;
            }
            if input[pos..].starts_with("<!--") {
                let end = input[pos..].find("-->").ok_or(NatError::Malformed)? + pos + 3;
                pos = end;
                continue;
            }
            if input[pos..].starts_with("<![CDATA[") {
                let end = input[pos..].find("]]>").ok_or(NatError::Malformed)? + pos + 3;
                let content = &input[pos + 9..end - 3];
                if let Some(node) = stack.last_mut() {
                    node.text.push_str(content);
                } else {
                    return Err(NatError::Malformed);
                }
                pos = end;
                continue;
            }
            let close = input[pos..].find('>').ok_or(NatError::Malformed)? + pos;
            let inner = input[pos + 1..close].trim();
            if inner.is_empty() {
                return Err(NatError::Malformed);
            }
            if let Some(name) = inner.strip_prefix('/') {
                let name = name.trim();
                if !valid_name(name) {
                    return Err(NatError::Malformed);
                }
                let completed = stack.pop().ok_or(NatError::Malformed)?;
                if completed.name != name {
                    return Err(NatError::Malformed);
                }
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(completed);
                } else if root.replace(completed).is_some() {
                    return Err(NatError::Malformed);
                }
            } else {
                let self_closing = inner.ends_with('/');
                let body = inner.strip_suffix('/').unwrap_or(inner).trim_end();
                let mut split = body.splitn(2, |c: char| c.is_ascii_whitespace());
                let name = split.next().ok_or(NatError::Malformed)?;
                if !valid_name(name) {
                    return Err(NatError::Malformed);
                }
                let mut attributes = Vec::new();
                let mut attrs = split.next().unwrap_or("").trim();
                while !attrs.is_empty() {
                    let eq = attrs.find('=').ok_or(NatError::Malformed)?;
                    let key = attrs[..eq].trim();
                    if !valid_name(key) || attributes.iter().any(|(k, _)| k == key) {
                        return Err(NatError::Malformed);
                    }
                    let rest = attrs[eq + 1..].trim_start();
                    let quote = rest.chars().next().ok_or(NatError::Malformed)?;
                    if quote != '"' && quote != '\'' {
                        return Err(NatError::Malformed);
                    }
                    let after = &rest[1..];
                    let end = after.find(quote).ok_or(NatError::Malformed)?;
                    let value = decode_entities(&after[..end])?;
                    if value.len() > 1024 {
                        return Err(NatError::Bounded);
                    }
                    attributes.push((key.to_owned(), value));
                    attrs = after[end + 1..].trim_start();
                }
                elements += 1;
                if elements > MAX_XML_ELEMENTS || stack.len() >= MAX_XML_DEPTH {
                    return Err(NatError::Bounded);
                }
                let node = XmlNode {
                    name: name.to_owned(),
                    attributes,
                    text: String::new(),
                    children: Vec::new(),
                };
                if self_closing {
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node);
                    } else if root.replace(node).is_some() {
                        return Err(NatError::Malformed);
                    }
                } else {
                    stack.push(node);
                }
            }
            pos = close + 1;
        } else {
            let next = input[pos..].find('<').map_or(bytes.len(), |i| pos + i);
            text_buffer.push_str(&input[pos..next]);
            if text_buffer.len() > MAX_DESCRIPTION {
                return Err(NatError::Bounded);
            }
            pos = next;
        }
    }
    flush_text(&mut stack, &mut text_buffer)?;
    if !stack.is_empty() {
        return Err(NatError::Malformed);
    }
    root.ok_or(NatError::Malformed)
}

/// Bounded XML parser (no DTD, no external entities).
pub fn parse_xml(input: &[u8]) -> Result<XmlNode, NatError> {
    if input.len() > MAX_DESCRIPTION {
        return Err(NatError::Bounded);
    }
    let text = std::str::from_utf8(input).map_err(|_| NatError::Malformed)?;
    parse_xml_impl(text)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgdDevice {
    pub location: UpnpLocation,
    pub service_type: String,
    pub control_url: UpnpLocation,
}

fn resolve_relative(
    base: &UpnpLocation,
    base_path: Option<&str>,
    target: &str,
) -> Result<UpnpLocation, NatError> {
    if target.len() > 512 || target.is_empty() || target.contains("..") {
        return Err(NatError::Malformed);
    }
    if target.starts_with("http://") || target.starts_with("HTTP://") {
        return validate_location(target, base.host);
    }
    if target.starts_with("https://") {
        return Err(NatError::Malformed);
    }
    let path = if target.starts_with('/') {
        target.to_owned()
    } else {
        let root = base_path.unwrap_or(&base.path);
        let dir_end = root.rfind('/').map_or(0, |i| i + 1);
        let mut joined = String::with_capacity(dir_end + target.len());
        joined.push_str(&root[..dir_end]);
        joined.push_str(target);
        joined
    };
    if path.len() > 512 || path.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(NatError::Malformed);
    }
    Ok(UpnpLocation {
        host: base.host,
        port: base.port,
        path,
    })
}

/// Parses an IGD device description XML and selects WANIPConnection or
/// WANPPPConnection control URL, bounded and host-pinned to the gateway.
pub fn parse_device_description(
    xml: &[u8],
    location: &UpnpLocation,
) -> Result<IgdDevice, NatError> {
    if xml.len() > MAX_DESCRIPTION {
        return Err(NatError::Bounded);
    }
    let root = parse_xml(xml)?;
    if !root.local_name().eq_ignore_ascii_case("root") {
        return Err(NatError::Malformed);
    }
    let url_base = root
        .find_text("URLBase")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let mut services = Vec::new();
    root.find_all("service", &mut services);
    if services.len() > 64 {
        return Err(NatError::Bounded);
    }
    let mut chosen: Option<(&str, &str)> = None;
    for service in services {
        let Some(service_type) = service.find_text("serviceType") else {
            continue;
        };
        if !(service_type.contains(":WANIPConnection:")
            || service_type.contains(":WANPPPConnection:"))
        {
            continue;
        }
        let Some(control) = service.find_text("controlURL") else {
            continue;
        };
        if control.is_empty() || control.len() > 256 {
            return Err(NatError::Malformed);
        }
        if chosen.is_none() {
            chosen = Some((service_type, control));
        }
    }
    let (service_type, control) = chosen.ok_or(NatError::UnsupportedGatewayOp)?;
    if service_type.len() > 150 {
        return Err(NatError::Bounded);
    }
    let control_url = resolve_relative(location, url_base, control)?;
    Ok(IgdDevice {
        location: location.clone(),
        service_type: service_type.to_owned(),
        control_url,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReply {
    pub status: u16,
    pub body: Vec<u8>,
}

pub trait UpnpTransport {
    fn get(&mut self, url: &UpnpLocation, max_bytes: usize) -> Result<HttpReply, NatError>;
    fn post(
        &mut self,
        url: &UpnpLocation,
        soap_action: &str,
        body: &[u8],
        max_bytes: usize,
    ) -> Result<HttpReply, NatError>;
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn soap_envelope(service_type: &str, action: &str, inner: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service}\">{inner}</u:{action}></s:Body></s:Envelope>",
        service = escape_xml(service_type),
    )
    .into_bytes()
}

pub fn build_get_external_ip(service_type: &str) -> (String, Vec<u8>) {
    (
        format!("{service_type}#GetExternalIPAddress"),
        soap_envelope(service_type, "GetExternalIPAddress", ""),
    )
}

pub fn build_add_port_mapping(
    service_type: &str,
    external_port: u16,
    internal_client: Ipv4Addr,
    internal_port: u16,
    protocol: PortProtocol,
    description: &str,
    lease_secs: u32,
) -> Result<(String, Vec<u8>), NatError> {
    validate_port(external_port)?;
    validate_port(internal_port)?;
    if description.len() > 64 || lease_secs > MAX_MAPPING_LEASE_SECS {
        return Err(NatError::Bounded);
    }
    let inner = format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external_port}</NewExternalPort><NewProtocol>{}</NewProtocol><NewInternalPort>{internal_port}</NewInternalPort><NewInternalClient>{}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>{}</NewPortMappingDescription><NewLeaseDuration>{lease_secs}</NewLeaseDuration>",
        protocol.upnp_name(),
        internal_client,
        escape_xml(description)
    );
    Ok((
        format!("{service_type}#AddPortMapping"),
        soap_envelope(service_type, "AddPortMapping", &inner),
    ))
}

pub fn build_delete_port_mapping(
    service_type: &str,
    external_port: u16,
    protocol: PortProtocol,
) -> Result<(String, Vec<u8>), NatError> {
    validate_port(external_port)?;
    let inner = format!(
        "<NewRemoteHost></NewRemoteHost><NewExternalPort>{external_port}</NewExternalPort><NewProtocol>{}</NewProtocol>",
        protocol.upnp_name()
    );
    Ok((
        format!("{service_type}#DeletePortMapping"),
        soap_envelope(service_type, "DeletePortMapping", &inner),
    ))
}

fn parse_soap_error(xml: &[u8]) -> Result<Option<(u16, String)>, NatError> {
    let root = parse_xml(xml)?;
    let Some(code_node) = root.find_first("errorCode") else {
        return Ok(None);
    };
    let code = code_node
        .text
        .trim()
        .parse::<u16>()
        .map_err(|_| NatError::Malformed)?;
    let description = root
        .find_first("errorDescription")
        .map(|n| n.text.trim().to_owned())
        .unwrap_or_default();
    Ok(Some((code, description)))
}

pub fn parse_external_ip_response(body: &[u8]) -> Result<Ipv4Addr, NatError> {
    if body.len() > MAX_SOAP_RESPONSE {
        return Err(NatError::Bounded);
    }
    let root = parse_xml(body)?;
    let text = root
        .find_text("NewExternalIPAddress")
        .ok_or(NatError::Malformed)?;
    let parsed: IpAddr = text.parse().map_err(|_| NatError::Malformed)?;
    match parsed {
        IpAddr::V4(v4) if !v4.is_unspecified() => Ok(v4),
        _ => Err(NatError::Malformed),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingSpec {
    pub external_port: u16,
    pub internal_client: Ipv4Addr,
    pub internal_port: u16,
    pub protocol: PortProtocol,
    pub description: String,
    pub lease_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMapping {
    pub spec: MappingSpec,
    pub expires_at_ms: u64,
    pub added_at_ms: u64,
}

/// UPnP gateway mapping state machine. Time is caller-supplied milliseconds;
/// network I/O happens through the injected transport so tests stay offline.
pub struct UpnpManager {
    location: Option<UpnpLocation>,
    device: Option<IgdDevice>,
    external_ip: Option<Ipv4Addr>,
    external_changed: bool,
    mappings: BTreeMap<(PortProtocol, u16), PortMapping>,
    max_lease_secs: u32,
    last_error: Option<NatError>,
}
impl UpnpManager {
    pub fn new() -> Self {
        Self {
            location: None,
            device: None,
            external_ip: None,
            external_changed: false,
            mappings: BTreeMap::new(),
            max_lease_secs: 3600,
            last_error: None,
        }
    }
    pub fn with_max_lease(max_lease_secs: u32) -> Result<Self, NatError> {
        if max_lease_secs == 0 || max_lease_secs > MAX_MAPPING_LEASE_SECS {
            return Err(NatError::Bounded);
        }
        let mut manager = Self::new();
        manager.max_lease_secs = max_lease_secs;
        Ok(manager)
    }
    pub fn location(&self) -> Option<&UpnpLocation> {
        self.location.as_ref()
    }
    pub fn device(&self) -> Option<&IgdDevice> {
        self.device.as_ref()
    }
    pub fn external_ip(&self) -> Option<Ipv4Addr> {
        self.external_ip
    }
    pub fn mappings(&self) -> impl Iterator<Item = &PortMapping> {
        self.mappings.values()
    }
    pub fn take_external_changed(&mut self) -> bool {
        std::mem::take(&mut self.external_changed)
    }
    pub fn last_error(&self) -> Option<NatError> {
        self.last_error
    }

    /// Parses an SSDP response and remembers the verified gateway location.
    pub fn ingest_ssdp(
        &mut self,
        packet: &[u8],
        source: IpAddr,
        now_ms: u64,
    ) -> Result<UpnpLocation, NatError> {
        let _ = now_ms;
        let response = parse_ssdp_response(packet, source)?;
        self.location = Some(response.location.clone());
        self.device = None;
        Ok(response.location)
    }

    /// Fetches and parses the device description from the verified location.
    pub fn probe(&mut self, transport: &mut dyn UpnpTransport) -> Result<(), NatError> {
        let location = self.location.clone().ok_or(NatError::NotConfigured)?;
        let reply = transport.get(&location, MAX_DESCRIPTION)?;
        if reply.status != 200 {
            return Err(NatError::Http(HttpStatus(reply.status)));
        }
        let device = parse_device_description(&reply.body, &location)?;
        self.device = Some(device);
        self.external_ip = None;
        self.external_changed = false;
        Ok(())
    }

    fn soap_post(
        &self,
        transport: &mut dyn UpnpTransport,
        action: &str,
        body: &[u8],
    ) -> Result<HttpReply, NatError> {
        let device = self.device.as_ref().ok_or(NatError::NotConfigured)?;
        let reply = transport.post(&device.control_url, action, body, MAX_SOAP_RESPONSE)?;
        if reply.body.len() > MAX_SOAP_RESPONSE {
            return Err(NatError::Bounded);
        }
        if reply.status == 200 {
            return Ok(reply);
        }
        if let Ok(Some((code, _desc))) = parse_soap_error(&reply.body) {
            return Err(NatError::Soap(code));
        }
        Err(NatError::Http(HttpStatus(reply.status)))
    }

    /// Refreshes the gateway's reported external IPv4 address.
    pub fn refresh_external_ip(
        &mut self,
        transport: &mut dyn UpnpTransport,
        _now_ms: u64,
    ) -> Result<Ipv4Addr, NatError> {
        let device = self.device.as_ref().ok_or(NatError::NotConfigured)?;
        if !is_private_gateway_ip(device.control_url.host) {
            return Err(NatError::NotPrivateGateway);
        }
        let (action, body) = build_get_external_ip(&device.service_type);
        let reply = match self.soap_post(transport, &action, &body) {
            Ok(reply) => reply,
            Err(e) => {
                self.last_error = Some(e);
                return Err(e);
            }
        };
        let address = match parse_external_ip_response(&reply.body) {
            Ok(addr) => addr,
            Err(e) => {
                self.last_error = Some(e);
                return Err(e);
            }
        };
        let changed = self.external_ip.is_some_and(|old| old != address);
        if changed {
            self.external_changed = true;
            // Existing mappings may still be valid; caller can renew them.
        }
        self.external_ip = Some(address);
        Ok(address)
    }

    /// Ensures a mapping exists and renews it when more than half its lease has
    /// elapsed. Lease duration is capped to the configured maximum.
    pub fn ensure_mapping(
        &mut self,
        transport: &mut dyn UpnpTransport,
        mut spec: MappingSpec,
        now_ms: u64,
    ) -> Result<(), NatError> {
        validate_port(spec.external_port)?;
        validate_port(spec.internal_port)?;
        if spec.description.len() > 64 {
            return Err(NatError::Bounded);
        }
        spec.lease_secs = spec.lease_secs.clamp(1, self.max_lease_secs);
        let key = (spec.protocol, spec.external_port);
        if let Some(existing) = self.mappings.get(&key) {
            let lease_ms = u64::from(existing.spec.lease_secs) * 1000;
            let half = lease_ms / 2;
            if existing.spec == spec && now_ms.saturating_add(half) < existing.expires_at_ms {
                return Ok(());
            }
        }
        let device = self.device.as_ref().ok_or(NatError::NotConfigured)?;
        let (action, body) = build_add_port_mapping(
            &device.service_type,
            spec.external_port,
            spec.internal_client,
            spec.internal_port,
            spec.protocol,
            &spec.description,
            spec.lease_secs,
        )?;
        let result = self.soap_post(transport, &action, &body);
        if let Err(e) = result {
            self.last_error = Some(e);
            return Err(e);
        }
        self.mappings.insert(
            key,
            PortMapping {
                spec: spec.clone(),
                expires_at_ms: now_ms.saturating_add(u64::from(spec.lease_secs) * 1000),
                added_at_ms: now_ms,
            },
        );
        Ok(())
    }

    /// Renews mappings whose remaining lease is at or below half.
    pub fn renew_due(
        &mut self,
        transport: &mut dyn UpnpTransport,
        now_ms: u64,
    ) -> Result<usize, NatError> {
        let due: Vec<MappingSpec> = self
            .mappings
            .values()
            .filter(|m| {
                let half = u64::from(m.spec.lease_secs) * 500;
                now_ms.saturating_add(half) >= m.expires_at_ms
            })
            .map(|m| m.spec.clone())
            .collect();
        let mut renewed = 0;
        for spec in due {
            // Force renewal even though the old entry exists.
            let key = (spec.protocol, spec.external_port);
            let previous = self.mappings.remove(&key);
            match self.ensure_mapping(transport, spec.clone(), now_ms) {
                Ok(()) => renewed += 1,
                Err(error) => {
                    if let Some(previous) = previous {
                        self.mappings.insert(key, previous);
                    }
                    return Err(error);
                }
            }
        }
        Ok(renewed)
    }

    /// Deletes one mapping; UPnP error 714 (no such entry) is treated as gone.
    pub fn remove_mapping(
        &mut self,
        transport: &mut dyn UpnpTransport,
        external_port: u16,
        protocol: PortProtocol,
    ) -> Result<(), NatError> {
        validate_port(external_port)?;
        let key = (protocol, external_port);
        if !self.mappings.contains_key(&key) {
            return Ok(());
        }
        let device = self.device.as_ref().ok_or(NatError::NotConfigured)?;
        let (action, body) =
            build_delete_port_mapping(&device.service_type, external_port, protocol)?;
        match self.soap_post(transport, &action, &body) {
            Ok(_) => {}
            Err(NatError::Soap(714)) => {}
            Err(error) => {
                self.last_error = Some(error);
                return Err(error);
            }
        }
        self.mappings.remove(&key);
        Ok(())
    }

    /// Best-effort cleanup on shutdown: attempts every DeletePortMapping and
    /// clears local state even if some deletes fail. Returns first error seen.
    pub fn shutdown(&mut self, transport: &mut dyn UpnpTransport) -> Result<usize, NatError> {
        let keys: Vec<(PortProtocol, u16)> = self.mappings.keys().copied().collect();
        let mut failures = 0usize;
        let mut first_error = None;
        for (protocol, port) in keys {
            if let Err(error) = self.remove_mapping(transport, port, protocol) {
                failures += 1;
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
        // Drop any leftovers even when the gateway refused cleanup.
        self.mappings.clear();
        self.external_ip = None;
        if let Some(error) = first_error {
            self.last_error = Some(error);
            Err(error)
        } else {
            Ok(failures)
        }
    }
}
impl Default for UpnpManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Minimal pure-Rust HTTP/1.1 transport restricted to validated private gateway
/// endpoints. Redirects are never followed; response bodies are capped.
pub struct TcpUpnpTransport {
    timeout: Duration,
}
impl TcpUpnpTransport {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
    fn exchange(
        &self,
        request: &[u8],
        url: &UpnpLocation,
        max_bytes: usize,
    ) -> Result<HttpReply, NatError> {
        if !is_private_gateway_ip(url.host) || max_bytes > 1024 * 1024 {
            return Err(NatError::NotPrivateGateway);
        }
        let address = SocketAddr::new(url.host, url.port);
        let mut stream = TcpStream::connect_timeout(&address, self.timeout)
            .map_err(|_| NatError::GatewayUnavailable)?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|_| NatError::Transport)?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|_| NatError::Transport)?;
        stream.write_all(request).map_err(|_| NatError::Transport)?;
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let read = stream.read(&mut chunk).map_err(|_| NatError::Transport)?;
            if read == 0 {
                break;
            }
            if buffer.len() + read > max_bytes + 8192 {
                return Err(NatError::Bounded);
            }
            buffer.extend_from_slice(&chunk[..read]);
            if let Ok(Some((response, header_len))) =
                Response::parse(&buffer, &HttpLimits::default())
            {
                match response.framing().map_err(|_| NatError::Malformed)? {
                    ghosts_i2p_core::http::BodyFraming::Length(len) => {
                        let total = header_len + len as usize;
                        if len as usize > max_bytes {
                            return Err(NatError::Bounded);
                        }
                        if buffer.len() >= total {
                            return Ok(HttpReply {
                                status: response.code,
                                body: buffer[header_len..total].to_vec(),
                            });
                        }
                    }
                    ghosts_i2p_core::http::BodyFraming::None => {
                        return Ok(HttpReply {
                            status: response.code,
                            body: Vec::new(),
                        });
                    }
                    ghosts_i2p_core::http::BodyFraming::Chunked => {
                        if buffer.len() > max_bytes * 2 {
                            return Err(NatError::Bounded);
                        }
                        if let Ok(body) = ghosts_i2p_core::http::merge_chunked(
                            &buffer[header_len..],
                            &HttpLimits::default(),
                        ) {
                            if body.len() > max_bytes {
                                return Err(NatError::Bounded);
                            }
                            return Ok(HttpReply {
                                status: response.code,
                                body,
                            });
                        }
                    }
                }
            }
        }
        Err(NatError::Malformed)
    }
}
impl UpnpTransport for TcpUpnpTransport {
    fn get(&mut self, url: &UpnpLocation, max_bytes: usize) -> Result<HttpReply, NatError> {
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            url.request_target(),
            url.host
        );
        self.exchange(request.as_bytes(), url, max_bytes)
    }
    fn post(
        &mut self,
        url: &UpnpLocation,
        soap_action: &str,
        body: &[u8],
        max_bytes: usize,
    ) -> Result<HttpReply, NatError> {
        if body.len() > MAX_DESCRIPTION
            || soap_action.len() > 256
            || soap_action.contains(['\r', '\n'])
        {
            return Err(NatError::Bounded);
        }
        let mut request = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{}\"\r\nContent-Length: {}\r\n\r\n",
            url.request_target(),
            url.host,
            soap_action,
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(body);
        self.exchange(&request, url, max_bytes)
    }
}
