//! Reseed bootstrap: SU3 parsing/signature verification, bounded ZIP/RouterInfo
//! ingestion, and HTTPS fetch policy.
//!
//! This crate is transport-agnostic: [`fetch_https_su3`] requires a
//! caller-supplied [`ReseedTransport`]. The root `ghosts-i2p` crate supplies the
//! verified pure-Rust TLS 1.3 transport in `ghosts_i2p::reseed_tls`, while
//! [`UnavailableTlsTransport`] remains a fail-closed default for tests and
//! callers without a transport. Local SU3 fixtures are fully verified and
//! ingested offline.
use ghosts_i2p_core::{
    compression::{ArchiveError, ZipLimits, extract_entry, list_entries},
    http::Url,
    time::Timestamp,
    wire::Hash32,
};
use ghosts_i2p_crypto::legacy_signatures::{RsaCertificate, RsaPublicKey};
use ghosts_i2p_protocol::router_info::{MAX_RECORD_LEN, RouterInfo};
use std::{
    collections::BTreeMap,
    fmt,
    net::{IpAddr, Ipv6Addr},
    path::Path,
    time::Duration,
};

pub const MAX_RESEED_CONTENT: usize = 128 * 1024 * 1024;
pub const MAX_SU3_SIGNATURE: usize = 1024;
pub const MAX_SIGNER_ID: usize = 255;
pub const MAX_VERSION_LEN: usize = 64;
pub const MAX_CERT_PEM: usize = 64 * 1024;
const MAX_RESEED_DER: usize = 16 * 1024;
const RI_AGE_MS: u64 = 27 * 60 * 60 * 1000;
const RI_SKEW: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReseedError {
    Oversized,
    Truncated,
    TrailingBytes,
    BadMagic,
    UnsupportedVersion(u8),
    BadHeader,
    UnsupportedSignatureType(u16),
    BadContentType(u8),
    BadFileType(u8),
    UnknownSigner,
    ForgedSignature,
    Certificate,
    Pem,
    Archive(ArchiveError),
    InvalidRouter,
    RouterNetwork,
    RouterAge,
    Url,
    RedirectLimit,
    RedirectPolicy,
    HttpStatus(u16),
    Transport,
    Tls,
    TlsProviderUnavailable,
}
impl fmt::Display for ReseedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "reseed: {self:?}")
    }
}
impl std::error::Error for ReseedError {}
impl From<ArchiveError> for ReseedError {
    fn from(e: ArchiveError) -> Self {
        Self::Archive(e)
    }
}

/// Standard Base64 decoder for PEM certificate bodies (not I2P Base64).
fn pem_base64_decode(input: &[u8], max_output: usize) -> Result<Vec<u8>, ReseedError> {
    let mut out = Vec::new();
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    let mut padding = 0usize;
    let mut saw_padding = false;
    for &byte in input {
        if byte.is_ascii_whitespace() {
            continue;
        }
        if byte == b'=' {
            if !saw_padding {
                saw_padding = true;
            }
            padding += 1;
            if padding > 2 {
                return Err(ReseedError::Pem);
            }
            continue;
        }
        if saw_padding {
            return Err(ReseedError::Pem);
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(ReseedError::Pem),
        };
        accumulator = (accumulator << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out.len() >= max_output {
                return Err(ReseedError::Oversized);
            }
            out.push(((accumulator >> bits) & 0xff) as u8);
        }
    }
    if bits >= 6 {
        return Err(ReseedError::Pem);
    }
    if padding > 0 && (bits == 0 || padding != (bits / 2) as usize) {
        return Err(ReseedError::Pem);
    }
    if bits != 0 && (accumulator & ((1u32 << bits) - 1)) != 0 {
        return Err(ReseedError::Pem);
    }
    Ok(out)
}

/// Extract the first certificate body from a PEM string.
pub fn pem_certificate_der(pem: &str) -> Result<Vec<u8>, ReseedError> {
    if pem.len() > MAX_CERT_PEM {
        return Err(ReseedError::Oversized);
    }
    let start_marker = "-----BEGIN CERTIFICATE-----";
    let end_marker = "-----END CERTIFICATE-----";
    let start = pem.find(start_marker).ok_or(ReseedError::Pem)?;
    let body_start = start + start_marker.len();
    let end = pem[body_start..].find(end_marker).ok_or(ReseedError::Pem)? + body_start;
    let body = &pem.as_bytes()[body_start..end];
    let der = pem_base64_decode(body, MAX_RESEED_DER)?;
    if der.is_empty() {
        return Err(ReseedError::Pem);
    }
    Ok(der)
}

/// Decode all standard-Base64 PEM blocks carrying `label`. Used by the root
/// TLS listener for certificate chains and private keys; bounded to 8 blocks
/// and 64 KiB per block.
pub fn pem_der_blocks(pem: &str, label: &str) -> Result<Vec<Vec<u8>>, ReseedError> {
    if pem.len() > MAX_CERT_PEM * 2
        || label.is_empty()
        || label.len() > 32
        || !label
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b' ' || b == b'-')
    {
        return Err(ReseedError::Pem);
    }
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut rest = pem;
    let mut out = Vec::new();
    while let Some(start) = rest.find(&begin) {
        if out.len() >= 8 {
            return Err(ReseedError::Oversized);
        }
        let after = &rest[start + begin.len()..];
        let Some(finish) = after.find(&end) else {
            return Err(ReseedError::Pem);
        };
        let body = &after[..finish];
        let der = pem_base64_decode(body.as_bytes(), MAX_RESEED_DER)?;
        if der.is_empty() {
            return Err(ReseedError::Pem);
        }
        out.push(der);
        rest = &after[finish + end.len()..];
    }
    if out.is_empty() {
        return Err(ReseedError::Pem);
    }
    Ok(out)
}

/// i2pd bundled SU3 reseed signer certificates (copied from
/// `contrib/certificates/reseed` at PurpleI2P/i2pd and retaining upstream
/// attribution). These provide the default trust roots used like i2pd's
/// installed `<certsdir>/reseed` directory when no explicit certs path is set.
pub const BUNDLED_RESEED_CERTIFICATES: &[(&str, &str)] = &[
    (
        "acetone_at_mail.i2p.crt",
        include_str!("../../../contrib/certificates/reseed/acetone_at_mail.i2p.crt"),
    ),
    (
        "admin_at_likogan.dev.crt",
        include_str!("../../../contrib/certificates/reseed/admin_at_likogan.dev.crt"),
    ),
    (
        "admin_at_stormycloud.org.crt",
        include_str!("../../../contrib/certificates/reseed/admin_at_stormycloud.org.crt"),
    ),
    (
        "creativecowpat_at_mail.i2p.crt",
        include_str!("../../../contrib/certificates/reseed/creativecowpat_at_mail.i2p.crt"),
    ),
    (
        "damian.buho_at_proton.me.crt",
        include_str!("../../../contrib/certificates/reseed/damian.buho_at_proton.me.crt"),
    ),
    (
        "diyarciftci_at_protonmail.com.crt",
        include_str!("../../../contrib/certificates/reseed/diyarciftci_at_protonmail.com.crt"),
    ),
    (
        "echelon3_at_mail.i2p.crt",
        include_str!("../../../contrib/certificates/reseed/echelon3_at_mail.i2p.crt"),
    ),
    (
        "freedompeer_at_skhron.eu.crt",
        include_str!("../../../contrib/certificates/reseed/freedompeer_at_skhron.eu.crt"),
    ),
    (
        "i2p-reseed_at_mk16.de.crt",
        include_str!("../../../contrib/certificates/reseed/i2p-reseed_at_mk16.de.crt"),
    ),
    (
        "idk_at_stormycloud.org.crt",
        include_str!("../../../contrib/certificates/reseed/idk_at_stormycloud.org.crt"),
    ),
    (
        "igor_at_novg.net.crt",
        include_str!("../../../contrib/certificates/reseed/igor_at_novg.net.crt"),
    ),
    (
        "lazygravy_at_mail.i2p.crt",
        include_str!("../../../contrib/certificates/reseed/lazygravy_at_mail.i2p.crt"),
    ),
    (
        "orignal_at_mail.i2p.crt",
        include_str!("../../../contrib/certificates/reseed/orignal_at_mail.i2p.crt"),
    ),
    (
        "r4sas-reseed_at_mail.i2p.crt",
        include_str!("../../../contrib/certificates/reseed/r4sas-reseed_at_mail.i2p.crt"),
    ),
    (
        "rambler_at_mail.i2p.crt",
        include_str!("../../../contrib/certificates/reseed/rambler_at_mail.i2p.crt"),
    ),
    (
        "reseed_at_diva.exchange.crt",
        include_str!("../../../contrib/certificates/reseed/reseed_at_diva.exchange.crt"),
    ),
    (
        "reseedserver_at_mail.i2p.crt",
        include_str!("../../../contrib/certificates/reseed/reseedserver_at_mail.i2p.crt"),
    ),
    (
        "sahil_at_mail.i2p.crt",
        include_str!("../../../contrib/certificates/reseed/sahil_at_mail.i2p.crt"),
    ),
    (
        "vserod1488_at_proton.me.crt",
        include_str!("../../../contrib/certificates/reseed/vserod1488_at_proton.me.crt"),
    ),
];

/// Trusted SU3 signer keys indexed by certificate CN.
#[derive(Clone, Default)]
pub struct TrustStore {
    signers: BTreeMap<String, RsaPublicKey>,
}
impl TrustStore {
    pub fn new() -> Self {
        Self::default()
    }
    /// Adds a DER X.509 certificate; only its issuer CN and RSA key are used.
    pub fn add_der_certificate(&mut self, der: &[u8]) -> Result<String, ReseedError> {
        let cert = RsaCertificate::from_x509_der(der).map_err(|_| ReseedError::Certificate)?;
        let id = cert.common_name().to_owned();
        if id.is_empty() || id.len() > MAX_SIGNER_ID || id.chars().any(char::is_control) {
            return Err(ReseedError::Certificate);
        }
        if self.signers.contains_key(&id) {
            return Err(ReseedError::Certificate);
        }
        self.signers.insert(id.clone(), cert.public_key().clone());
        Ok(id)
    }
    pub fn add_pem_certificate(&mut self, pem: &str) -> Result<String, ReseedError> {
        let der = pem_certificate_der(pem)?;
        self.add_der_certificate(&der)
    }
    /// Loads the bundled i2pd-compatible default reseed signer set.
    pub fn bundled() -> Result<Self, ReseedError> {
        let mut store = Self::new();
        for (_, pem) in BUNDLED_RESEED_CERTIFICATES {
            store.add_pem_certificate(pem)?;
        }
        Ok(store)
    }

    /// Uses an explicit operator certificate directory when provided, otherwise
    /// falls back to the bundled default i2pd signer set.
    pub fn load_directory_or_bundled(dir: Option<&Path>) -> Result<Self, ReseedError> {
        match dir {
            Some(dir) => Self::load_directory(dir),
            None => Self::bundled(),
        }
    }

    /// Loads every `.crt` PEM file from `dir`; malformed files fail closed.
    pub fn load_directory(dir: &Path) -> Result<Self, ReseedError> {
        let entries = std::fs::read_dir(dir).map_err(|_| ReseedError::Pem)?;
        let mut paths = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|_| ReseedError::Pem)?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("crt") {
                paths.push(path);
            }
        }
        paths.sort();
        let mut store = Self::new();
        for path in paths {
            let metadata = std::fs::metadata(&path).map_err(|_| ReseedError::Pem)?;
            if metadata.len() > MAX_CERT_PEM as u64 {
                return Err(ReseedError::Oversized);
            }
            let pem = std::fs::read_to_string(&path).map_err(|_| ReseedError::Pem)?;
            store.add_pem_certificate(&pem)?;
        }
        Ok(store)
    }
    pub fn len(&self) -> usize {
        self.signers.len()
    }
    pub fn is_empty(&self) -> bool {
        self.signers.is_empty()
    }
    pub fn contains(&self, signer: &str) -> bool {
        self.signers.contains_key(signer)
    }
}

/// Parsed SU3 container. Signature verification is mandatory before ingest.
#[derive(Debug, Clone, Copy)]
pub struct Su3<'a> {
    pub format_version: u8,
    pub signature_type: u16,
    pub version: &'a [u8],
    pub signer_id: &'a str,
    pub content: &'a [u8],
    signed: &'a [u8],
    signature: &'a [u8],
}

fn read_u16_be(bytes: &[u8], offset: usize) -> Result<u16, ReseedError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or(ReseedError::Truncated)?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}
fn read_u64_be(bytes: &[u8], offset: usize) -> Result<u64, ReseedError> {
    let slice = bytes
        .get(offset..offset + 8)
        .ok_or(ReseedError::Truncated)?;
    Ok(u64::from_be_bytes(slice.try_into().expect("fixed slice")))
}

impl<'a> Su3<'a> {
    pub fn parse(input: &'a [u8], max_content: usize) -> Result<Self, ReseedError> {
        if input.len() < 40 {
            return Err(ReseedError::Truncated);
        }
        if &input[..7] != b"I2Psu3\0" {
            return Err(ReseedError::BadMagic);
        }
        let format_version = input[7];
        if format_version > 1 {
            return Err(ReseedError::UnsupportedVersion(format_version));
        }
        let signature_type = read_u16_be(input, 8)?;
        let signature_len = usize::from(read_u16_be(input, 10)?);
        if signature_len == 0 || signature_len > MAX_SU3_SIGNATURE {
            return Err(ReseedError::BadHeader);
        }
        let version_len = usize::from(input[13]);
        let signer_len = usize::from(input[15]);
        if version_len > MAX_VERSION_LEN || signer_len == 0 || signer_len > MAX_SIGNER_ID {
            return Err(ReseedError::BadHeader);
        }
        let content_len_u64 = read_u64_be(input, 16)?;
        let content_len = usize::try_from(content_len_u64).map_err(|_| ReseedError::Oversized)?;
        if content_len > max_content || content_len > MAX_RESEED_CONTENT {
            return Err(ReseedError::Oversized);
        }
        let file_type = input[25];
        if file_type != 0 {
            return Err(ReseedError::BadFileType(file_type));
        }
        let content_type = input[27];
        if content_type != 3 {
            return Err(ReseedError::BadContentType(content_type));
        }
        let version_start = 40usize;
        let signer_start = version_start
            .checked_add(version_len)
            .ok_or(ReseedError::Oversized)?;
        let content_start = signer_start
            .checked_add(signer_len)
            .ok_or(ReseedError::Oversized)?;
        let signature_start = content_start
            .checked_add(content_len)
            .ok_or(ReseedError::Oversized)?;
        let end = signature_start
            .checked_add(signature_len)
            .ok_or(ReseedError::Oversized)?;
        if end > input.len() {
            return Err(ReseedError::Truncated);
        }
        if end != input.len() {
            return Err(ReseedError::TrailingBytes);
        }
        let version = &input[version_start..signer_start];
        let signer = std::str::from_utf8(&input[signer_start..content_start])
            .map_err(|_| ReseedError::BadHeader)?;
        if signer.is_empty()
            || !signer.is_ascii()
            || signer.chars().any(|c| c.is_control() || c == '\0')
        {
            return Err(ReseedError::BadHeader);
        }
        let content = &input[content_start..signature_start];
        let signed = &input[..signature_start];
        let signature = &input[signature_start..end];
        Ok(Self {
            format_version,
            signature_type,
            version,
            signer_id: signer,
            content,
            signed,
            signature,
        })
    }

    /// Verifies the RSA-raw SHA-512 signature against a trusted signer CN.
    pub fn verify(&self, trust: &TrustStore) -> Result<(), ReseedError> {
        if self.signature_type != 6 {
            return Err(ReseedError::UnsupportedSignatureType(self.signature_type));
        }
        let key = trust
            .signers
            .get(self.signer_id)
            .ok_or(ReseedError::UnknownSigner)?;
        if !key.verify_su3(self.signed, self.signature) {
            return Err(ReseedError::ForgedSignature);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ReseedLimits {
    pub max_su3_content: usize,
    pub max_entries: usize,
    pub max_entry_size: usize,
    pub max_total_size: usize,
}
impl Default for ReseedLimits {
    fn default() -> Self {
        Self {
            max_su3_content: MAX_RESEED_CONTENT,
            max_entries: 4096,
            max_entry_size: 64 * 1024,
            max_total_size: 16 * 1024 * 1024,
        }
    }
}

/// Accepted RouterInfo records from one verified SU3 archive.
#[derive(Debug, Clone)]
pub struct ReseedBatch {
    pub signer_id: String,
    pub routers: Vec<Vec<u8>>,
    pub hashes: Vec<Hash32>,
}

/// Verifies SU3 signature, reads the bounded ZIP archive and validates every
/// RouterInfo for `network` at `now`. Any malformed entry fails closed.
pub fn ingest_su3(
    input: &[u8],
    trust: &TrustStore,
    limits: &ReseedLimits,
    network: u8,
    now: Timestamp,
    future_skew: Duration,
) -> Result<ReseedBatch, ReseedError> {
    let container = Su3::parse(input, limits.max_su3_content)?;
    container.verify(trust)?;
    ingest_zip_content(
        container.content,
        container.signer_id,
        limits,
        network,
        now,
        future_skew,
    )
}

/// Reads a local operator-supplied ZIP archive and validates every contained
/// self-signed RouterInfo for `network`, age and resource limits. ZIP support
/// does not bypass RouterInfo signature verification.
pub fn ingest_zip(
    input: &[u8],
    limits: &ReseedLimits,
    network: u8,
    now: Timestamp,
    future_skew: Duration,
) -> Result<ReseedBatch, ReseedError> {
    if input.len() > limits.max_su3_content {
        return Err(ReseedError::Oversized);
    }
    ingest_zip_content(input, "local-zip", limits, network, now, future_skew)
}

fn ingest_zip_content(
    content: &[u8],
    signer_id: &str,
    limits: &ReseedLimits,
    network: u8,
    now: Timestamp,
    future_skew: Duration,
) -> Result<ReseedBatch, ReseedError> {
    let zip_limits = ZipLimits {
        max_entries: limits.max_entries,
        max_name_len: 255,
        max_output: limits.max_entry_size,
    };
    let entries = list_entries(content, &zip_limits)?;
    if entries.len() > limits.max_entries {
        return Err(ReseedError::Oversized);
    }
    let mut routers = Vec::new();
    let mut hashes = Vec::new();
    let mut total = 0usize;
    for entry in &entries {
        if entry.is_directory() {
            continue;
        }
        if entry.uncompressed_size as usize > limits.max_entry_size
            || entry.uncompressed_size as usize > MAX_RECORD_LEN
        {
            return Err(ReseedError::Oversized);
        }
        let bytes = extract_entry(content, entry, limits.max_entry_size)?;
        total = total
            .checked_add(bytes.len())
            .ok_or(ReseedError::Oversized)?;
        if total > limits.max_total_size {
            return Err(ReseedError::Oversized);
        }
        let info = RouterInfo::parse(&bytes).map_err(|_| ReseedError::InvalidRouter)?;
        info.verify_envelope(
            network,
            now,
            Duration::from_millis(RI_AGE_MS - 1),
            future_skew,
        )
        .map_err(|e| match e {
            ghosts_i2p_protocol::router_info::RouterInfoError::WrongNetwork => {
                ReseedError::RouterNetwork
            }
            ghosts_i2p_protocol::router_info::RouterInfoError::Expired
            | ghosts_i2p_protocol::router_info::RouterInfoError::Future => ReseedError::RouterAge,
            _ => ReseedError::InvalidRouter,
        })?;
        hashes.push(*info.identity().ident_hash());
        routers.push(bytes);
    }
    if routers.is_empty() {
        return Err(ReseedError::InvalidRouter);
    }
    let _ = RI_SKEW;
    Ok(ReseedBatch {
        signer_id: signer_id.to_owned(),
        routers,
        hashes,
    })
}

/// Validated HTTPS reseed endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReseedUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Parses and validates a reseed URL. Plain HTTP, credentials, fragments,
/// localhost, private/literal IPs and non-DNS names are rejected (SSRF policy).
pub fn parse_reseed_url(input: &str) -> Result<ReseedUrl, ReseedError> {
    if input.len() > 2048 || input.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(ReseedError::Url);
    }
    let mut url = Url::default();
    if !url.parse(input) {
        return Err(ReseedError::Url);
    }
    if !url.schema.eq_ignore_ascii_case("https") {
        return Err(ReseedError::Url);
    }
    if !url.user.is_empty() || !url.pass.is_empty() || !url.frag.is_empty() {
        return Err(ReseedError::Url);
    }
    let host = url.host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.len() > 253
        || url.ipv6
        || host.parse::<IpAddr>().is_ok()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || !host.contains('.')
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(ReseedError::Url);
    }
    let path = if url.path.is_empty() {
        "/".to_owned()
    } else if url.has_query {
        format!("{}?{}", url.path, url.query)
    } else {
        url.path.clone()
    };
    if path.len() > 1024 || path.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(ReseedError::Url);
    }
    Ok(ReseedUrl {
        host,
        port: if url.port == 0 { 443 } else { url.port },
        path,
    })
}

/// Validates one plain-HTTP Yggdrasil mesh reseed URL (`http://[mesh-v6][:port]/`).
/// Only literal IPv6 addresses in the mesh range are accepted; the SU3 body is
/// still verified against trusted signer certificates after download.
pub fn parse_ygg_reseed_url(input: &str) -> Result<ReseedUrl, ReseedError> {
    if input.is_empty()
        || input.len() > 2048
        || input.bytes().any(|b| b.is_ascii_control() || b == b' ')
    {
        return Err(ReseedError::Url);
    }
    let mut url = Url::default();
    if !url.parse(input)
        || !url.schema.eq_ignore_ascii_case("http")
        || !url.ipv6
        || !url.user.is_empty()
        || !url.pass.is_empty()
        || !url.frag.is_empty()
        || url.has_query
        || input
            .split_once(']')
            .is_some_and(|(_, rest)| rest.starts_with(":0"))
    {
        return Err(ReseedError::Url);
    }
    let ip = url
        .host
        .parse::<Ipv6Addr>()
        .ok()
        .filter(|ip| ghosts_i2p_core::config::is_yggdrasil_ipv6(*ip))
        .ok_or(ReseedError::Url)?;
    let path = if url.path.is_empty() || url.path == "/" {
        "/i2pseeds.su3".to_owned()
    } else {
        url.path.clone()
    };
    if path.len() > 1024 || path.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err(ReseedError::Url);
    }
    Ok(ReseedUrl {
        host: ip.to_string(),
        port: if url.port == 0 { 80 } else { url.port },
        path,
    })
}

fn resolve_ygg_location(current: &ReseedUrl, location: &str) -> Result<ReseedUrl, ReseedError> {
    let location = location.trim();
    if location.starts_with('/') {
        return parse_ygg_reseed_url(&format!(
            "http://[{}]:{}{}",
            current.host, current.port, location
        ));
    }
    parse_ygg_reseed_url(location)
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Transport abstraction so redirect/retry policy is testable offline. A real
/// implementation must provide verified pure-Rust TLS; the root crate's
/// `reseed_tls::TlsReseedTransport` is the approved production transport.
pub trait ReseedTransport {
    fn get(&mut self, host: &str, port: u16, path: &str) -> Result<HttpResponse, ReseedError>;
}

/// Fail-closed transport for callers that do not inject a verified TLS
/// implementation. Never falls back to plaintext or native TLS.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableTlsTransport;
impl ReseedTransport for UnavailableTlsTransport {
    fn get(&mut self, _host: &str, _port: u16, _path: &str) -> Result<HttpResponse, ReseedError> {
        Err(ReseedError::TlsProviderUnavailable)
    }
}

#[derive(Debug, Clone)]
pub struct FetchPolicy {
    pub max_redirects: usize,
    pub max_attempts: usize,
    pub max_body: usize,
    pub allow_cross_host_redirects: bool,
}
impl Default for FetchPolicy {
    fn default() -> Self {
        Self {
            max_redirects: 3,
            max_attempts: 3,
            max_body: MAX_RESEED_CONTENT,
            allow_cross_host_redirects: false,
        }
    }
}

fn resolve_location(current: &ReseedUrl, location: &str) -> Result<ReseedUrl, ReseedError> {
    let location = location.trim();
    if location.starts_with('/') {
        let mut url = current.clone();
        url.path = location.to_owned();
        return parse_reseed_url(&format!("https://{}:{}{}", url.host, url.port, url.path));
    }
    parse_reseed_url(location)
}

/// Fetches an SU3 reseed body over a validated Yggdrasil HTTP URL using the
/// supplied transport, with the same redirect, size and retry policy as HTTPS.
pub fn fetch_yggdrasil_su3(
    url: &str,
    policy: &FetchPolicy,
    transport: &mut dyn ReseedTransport,
) -> Result<Vec<u8>, ReseedError> {
    if policy.max_attempts == 0 || policy.max_attempts > 8 || policy.max_redirects > 8 {
        return Err(ReseedError::RedirectPolicy);
    }
    let original = parse_ygg_reseed_url(url)?;
    let mut last_error = ReseedError::Transport;
    for _attempt in 0..policy.max_attempts {
        let mut current = original.clone();
        let mut redirects = 0usize;
        loop {
            match transport.get(&current.host, current.port, &current.path) {
                Ok(response) => {
                    if response.body.len() > policy.max_body {
                        return Err(ReseedError::Oversized);
                    }
                    if response.status == 200 {
                        return Ok(response.body);
                    }
                    if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                        if redirects >= policy.max_redirects {
                            return Err(ReseedError::RedirectLimit);
                        }
                        let location = response
                            .headers
                            .iter()
                            .find(|(name, _)| name.eq_ignore_ascii_case("location"))
                            .map(|(_, value)| value.as_str())
                            .ok_or(ReseedError::RedirectPolicy)?;
                        let next = resolve_ygg_location(&current, location)?;
                        if !policy.allow_cross_host_redirects && next.host != original.host {
                            return Err(ReseedError::RedirectPolicy);
                        }
                        redirects += 1;
                        current = next;
                        continue;
                    }
                    if response.status == 429 || response.status >= 500 {
                        last_error = ReseedError::HttpStatus(response.status);
                        break;
                    }
                    return Err(ReseedError::HttpStatus(response.status));
                }
                Err(error) => {
                    last_error = error;
                    break;
                }
            }
        }
    }
    Err(last_error)
}

/// Fetches a reseed SU3 body through `transport` with validated HTTPS URLs,
/// redirect limits/policy, response-size cap and bounded retries. Redirect
/// downgrades and unexpected hosts are rejected. The returned bytes still need
/// [`Su3`] verification and [`ingest_su3`].
pub fn fetch_https_su3(
    url: &str,
    policy: &FetchPolicy,
    transport: &mut dyn ReseedTransport,
) -> Result<Vec<u8>, ReseedError> {
    if policy.max_attempts == 0 || policy.max_attempts > 8 || policy.max_redirects > 8 {
        return Err(ReseedError::RedirectPolicy);
    }
    let original = parse_reseed_url(url)?;
    let mut last_error = ReseedError::TlsProviderUnavailable;
    for _attempt in 0..policy.max_attempts {
        let mut current = original.clone();
        let mut redirects = 0usize;
        loop {
            match transport.get(&current.host, current.port, &current.path) {
                Ok(response) => {
                    if response.body.len() > policy.max_body {
                        return Err(ReseedError::Oversized);
                    }
                    if response.status == 200 {
                        return Ok(response.body);
                    }
                    if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                        if redirects >= policy.max_redirects {
                            return Err(ReseedError::RedirectLimit);
                        }
                        let location = response
                            .headers
                            .iter()
                            .find(|(name, _)| name.eq_ignore_ascii_case("location"))
                            .map(|(_, value)| value.as_str())
                            .ok_or(ReseedError::RedirectPolicy)?;
                        let next = resolve_location(&current, location)?;
                        if !policy.allow_cross_host_redirects && next.host != original.host {
                            return Err(ReseedError::RedirectPolicy);
                        }
                        redirects += 1;
                        current = next;
                        continue;
                    }
                    if response.status == 429 || response.status >= 500 {
                        last_error = ReseedError::HttpStatus(response.status);
                        break;
                    }
                    return Err(ReseedError::HttpStatus(response.status));
                }
                Err(error) => {
                    last_error = error;
                    break;
                }
            }
        }
    }
    Err(last_error)
}
