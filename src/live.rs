//! Linux live router runtime: mio event loop around RouterEngine, nonblocking
//! NTCP2 TCP connections, Unix control socket and bounded handshake/data state.
//! NTCP2 is the first live transport; NetDb/tunnel routing still sits above it.
#![allow(clippy::too_many_arguments)]
mod client;
mod control_tls;
mod destination_session;
mod floodfill;
mod ssu2;
mod torrent;
mod web;
use crate::{
    control::{
        ConfigProposal, ConfigView, Control, DestinationAction, GeoIpAction, GeoIpView,
        LeaseSetStatus, LocalDestinationStatus, LookupAction, MAX_REQUEST, NetDbRouterStatus,
        PeerAction, PeerStatus, ReseedAction, RuntimeStats, ServiceAction, ServiceStatus,
        StreamStatus, TunnelAction, TunnelConfigAction, TunnelConfigSectionStatus,
        TunnelConfigView, TunnelDetail, TunnelStatus,
    },
    engine::{Error as EngineError, RouterEngine},
    nat::{
        NatError, PortProtocol,
        natpmp::{NatPmpClient, NatPmpTransport, UdpNatPmpTransport},
        upnp::{MappingSpec, UpnpManager, UpnpTransport},
    },
    router::{Error as RouterError, Router},
};
pub use floodfill::FloodfillMetrics;
use floodfill::FloodfillState;
use ghosts_i2p_client::{
    address_book::{AddressBook, MAX_SUBSCRIPTION_BYTES, decode_destination},
    bob::{BobBackend, StartRequest, TunnelStatus as BobTunnelStatus, TunnelType},
    tcp_tunnel::{ForwardConfig, Target as TcpTunnelTarget, TcpForwarder},
    udp_tunnel::UdpForwarder,
};
use ghosts_i2p_core::{
    compression::gunzip,
    config::{DestinationOptions, ParseLimits, RouterConfig, parse_tunnels_config},
    encoding::{Limits, base64_decode, base64_encode, base64_encoded_len, format_destination},
    family as family_names,
    http::{BodyFraming, HttpError, HttpLimits, Response, Url, merge_chunked},
    time::{
        AdjustmentPolicy, Clock, Monotonic, SystemClock, TimeAdjuster, Timestamp,
        sync::{
            Datagram as NtpDatagram, Progress as NtpProgress, Server as NtpServer,
            Supervisor as NtpSupervisor,
        },
    },
    wire::{ByteCursor, DestinationHash, Hash32, MessageId, RouterHash, TunnelId},
};
use ghosts_i2p_crypto::{
    blinding::{BlindedPublicKey, date_string},
    modern::x25519::{X25519Private, X25519Public},
};
use ghosts_i2p_destination::{
    datagram::{
        MAX_DATAGRAM_SIZE, PROTOCOL_DATAGRAM, PROTOCOL_DATAGRAM2, PROTOCOL_DATAGRAM3, PROTOCOL_RAW,
        PROTOCOL_STREAMING, decode_data_message, encode_data_message,
    },
    garlic::{Clove, Delivery as GarlicDelivery, replies::ReplyFlight},
    ratchet::{
        existing::{
            Control as SessionControl, DEFAULT_RECEIVE_WINDOW,
            handshake::{self, Initiation, Listener, Reply, Waiting},
            table::Table,
        },
        oneway::{
            PendingReply, ReplyKey as OneWayReplyKey, RouterReceiver,
            lookup::{
                Answer as OneWayAnswer, Attempt as OneWayAttempt, Query as OneWayQuery,
                Registry as OneWayLookupRegistry,
            },
        },
    },
    receipts::{Receipt as SessionReceipt, Response as AckResponse, SessionId},
    streaming::{
        Connection as StreamConnection, Error as StreamError, FLAG_ECHO, FLAG_FROM_INCLUDED,
        FLAG_MAX_PACKET_SIZE, FLAG_SYN, MAX_PACKET_SIZE as STREAM_MAX_PACKET_SIZE,
        MTU as STREAM_MTU, Packet as StreamPacket, State as StreamState,
    },
};
use ghosts_i2p_netdb::{
    family::{FamilyCertificates, FamilyError, FamilySigner},
    publication::{Error as PublicationError, Publication},
    requests::{Attempt, Step, Ticket},
    reseed::{ReseedError, ReseedLimits, TrustStore, ingest_su3, ingest_zip},
    selection::{Candidate, PathPolicy, select_path_with_policy},
    store::{Change, Key},
};
use ghosts_i2p_protocol::{
    i2np::{
        Error as I2npError, Format, Kind, Lookup, LookupKind, MAX_PAYLOAD, Message, Payload,
        ReplyEncryption, SearchReply, StoreReply, database_store, delivery_status, tunnel_gateway,
    },
    identity::{CryptoKeyType, IdentityEx, KeyRole, PrivateKeys},
    lease_set::{
        AuthMethod, ClientSecret, ENCRYPTED, EncryptedLeaseSet, Lease, LeaseSet, LeaseSetError,
        Publication as LeasePublication, STANDARD, build_encrypted, build_standard,
    },
    router_info::{BuildAddress, Options, RouterInfo, RouterInfoError, Transport, is_public_ip},
};
use ghosts_i2p_transport::{
    manager::{Error as ManagerError, Handle, Mode},
    ntcp2::{
        Error as Ntcp2Error, Initiator, Received, ReplayCache, Responder, Session, Time,
        responder_request_len_with_reserved_policy_and_version,
    },
};
use ghosts_i2p_tunnel::{
    Error as TunnelError,
    build::{InboundEstablished, InboundPending, RelayAction, relay_short_build},
    config::{Hop, Inbound, Target},
    data::{
        Delivery,
        endpoint::{Complete, Endpoint},
        pack, unpack,
    },
    pool::{Peer as PoolPeer, Pool, Request as TunnelBuildRequest},
    transit::{Forwarded, Policy as TransitPolicy, Registry},
};
use mio::{
    Events, Interest, Poll, Token,
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
    os::unix::net::UnixListener as StdUnixListener,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const TOKEN_NTCP_LISTENER: Token = Token(1);
const TOKEN_CONTROL_LISTENER: Token = Token(2);
const TOKEN_SOCKS_LISTENER: Token = Token(3);
const TOKEN_HTTP_LISTENER: Token = Token(4);
const TOKEN_SAM_LISTENER: Token = Token(5);
const TOKEN_I2CP_LISTENER: Token = Token(6);
const TOKEN_SSU2_UDP: Token = Token(7);
const TOKEN_NTP_UDP: Token = Token(8);
const TOKEN_SAM_UDP: Token = Token(9);
const TOKEN_CONTROL_TLS_LISTENER: Token = Token(10);
const TOKEN_WEB_LISTENER: Token = Token(11);
const TOKEN_SSU2_PROXY_TCP: Token = Token(12);
const TOKEN_BOB_LISTENER: Token = Token(13);
const TOKEN_NTCP_BASE: usize = 16;
const TOKEN_FORWARD_BASE: usize = 300_000;
const TOKEN_BOB_PROXY_BASE: usize = 350_000;
const MAX_BOB_PROXY: usize = 1024;
const TOKEN_UDP_BASE: usize = 400_000;
const TOKEN_CLIENT_BASE: usize = 500_000;
const TOKEN_CONTROL_BASE: usize = 1_000_000;
const TOKEN_TLS_CONTROL_BASE: usize = 1_200_000;
const TOKEN_WEB_BASE: usize = 1_500_000;
const TOKEN_PROXY_BASE: usize = 2_000_000;
const TOKEN_TORRENT_LISTENER_BASE: usize = 2_500_000;
const TOKEN_TORRENT_CONN_BASE: usize = 2_600_000;
const MAX_HANDSHAKE: usize = 944;
const MAX_PADDING: usize = MAX_HANDSHAKE - 64;
const NETDB_LOOKUP_SEEDS: usize = 16;
const NETDB_MAX_LOOKUPS: usize = 16;
const NETDB_MAX_DISCOVERY_QUEUE: usize = 4096;
const NETDB_DISCOVERY_ROUTER_LIMIT: usize = 12_000;
const MAX_READ_BUFFER: usize = 128 * 1024;
const MAX_WRITE_BUFFER: usize = 512 * 1024;
const MAX_CONTROL_CONNECTIONS: usize = 16;
const SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(60);
const SUBSCRIPTION_RETRY: Duration = Duration::from_secs(60);
const SUBSCRIPTION_REFRESH: Duration = Duration::from_secs(3600);
const MAX_SUBSCRIPTION_RESPONSE: usize = MAX_SUBSCRIPTION_BYTES * 2;
const DESTINATIONS_RECORD: &str = "destinations";
const DESTINATIONS_KIND: u16 = 0x2002;
const MAX_DESTINATIONS: usize = 64;
const DESTINATION_ENTRY_LEN: usize = PrivateKeys::SERIALIZED_LEN + 32;
const DESTINATIONS_MAX_LEN: usize = 2 + MAX_DESTINATIONS * DESTINATION_ENTRY_LEN;
const DESTINATION_ACK_REQUEST_INTERVAL: Duration = Duration::from_secs(33);
const DESTINATION_ROTATION_TAG_THRESHOLD: u16 = 7680;
const DESTINATION_ROTATION_RETRY: Duration = Duration::from_secs(5);
const DESTINATION_SESSION_WIRE_BUDGET: usize = 65_519;
const MAX_PENDING_DESTINATION_HANDSHAKES: usize = 1024;
const MAX_REMOTE_DESTINATIONS: usize = 4096;
const MAX_INBOUND_STREAM_BUFFER: usize = 1 << 20;
const STREAM_ESTABLISH_TIMEOUT: Duration = Duration::from_secs(60);
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const STREAM_CLOSED_RETENTION: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub enum LiveError {
    Io(io::ErrorKind),
    Engine(EngineError),
    Router(RouterError),
    Manager(ManagerError),
    Ntcp2(Ntcp2Error),
    Protocol(I2npError),
    RouterInfo(RouterInfoError),
    Reseed(ReseedError),
    Family(FamilyError),
    Tunnel(TunnelError),
    LeaseSet(LeaseSetError),
    Publication(PublicationError),
    Nat(NatError),
    Store,
    NoTunnel,
    NotConfigured,
    Untrusted,
    HiddenRouter,
    Encrypted,
    Stream(StreamError),
    Datagram(ghosts_i2p_destination::datagram::Error),
    I2cp(ghosts_i2p_client::i2cp::Error),
    Ssu2(ghosts_i2p_transport::ssu2::packet::Error),
    Entropy,
    Config,
    Address,
    MissingAddress,
    Capacity,
    NotConnected,
    Oversized,
    Shutdown,
}
impl fmt::Display for LiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "live router: {self:?}")
    }
}
impl std::error::Error for LiveError {}
impl From<io::Error> for LiveError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}
impl From<EngineError> for LiveError {
    fn from(error: EngineError) -> Self {
        Self::Engine(error)
    }
}
impl From<RouterError> for LiveError {
    fn from(error: RouterError) -> Self {
        Self::Router(error)
    }
}
impl From<ManagerError> for LiveError {
    fn from(error: ManagerError) -> Self {
        Self::Manager(error)
    }
}
impl From<Ntcp2Error> for LiveError {
    fn from(error: Ntcp2Error) -> Self {
        Self::Ntcp2(error)
    }
}
impl From<I2npError> for LiveError {
    fn from(error: I2npError) -> Self {
        Self::Protocol(error)
    }
}
impl From<NatError> for LiveError {
    fn from(error: NatError) -> Self {
        Self::Nat(error)
    }
}
impl From<FamilyError> for LiveError {
    fn from(error: FamilyError) -> Self {
        Self::Family(error)
    }
}
impl From<PublicationError> for LiveError {
    fn from(error: PublicationError) -> Self {
        Self::Publication(error)
    }
}
impl From<ghosts_i2p_transport::ssu2::packet::Error> for LiveError {
    fn from(error: ghosts_i2p_transport::ssu2::packet::Error) -> Self {
        Self::Ssu2(error)
    }
}
impl From<ghosts_i2p_client::i2cp::Error> for LiveError {
    fn from(error: ghosts_i2p_client::i2cp::Error) -> Self {
        Self::I2cp(error)
    }
}
impl From<ghosts_i2p_destination::datagram::Error> for LiveError {
    fn from(error: ghosts_i2p_destination::datagram::Error) -> Self {
        Self::Datagram(error)
    }
}
impl From<StreamError> for LiveError {
    fn from(error: StreamError) -> Self {
        Self::Stream(error)
    }
}
impl From<LeaseSetError> for LiveError {
    fn from(error: LeaseSetError) -> Self {
        Self::LeaseSet(error)
    }
}
impl From<TunnelError> for LiveError {
    fn from(error: TunnelError) -> Self {
        Self::Tunnel(error)
    }
}
impl From<ReseedError> for LiveError {
    fn from(error: ReseedError) -> Self {
        Self::Reseed(error)
    }
}
impl From<RouterInfoError> for LiveError {
    fn from(error: RouterInfoError) -> Self {
        Self::RouterInfo(error)
    }
}

#[derive(Debug, Clone)]
pub struct LiveSettings {
    pub listen: SocketAddr,
    /// Public NTCP2 address to publish in RouterInfo; port 0 uses bound port.
    pub advertised: Option<SocketAddr>,
    /// Enable the NTCP2 TCP listener (configuration `ntcp2.enabled`).
    pub ntcp_enabled: bool,
    /// Publish the NTCP2 address in the local RouterInfo (`ntcp2.published`).
    pub ntcp_published: bool,
    /// Optional SSU2 UDP listener address; None disables SSU2.
    pub ssu2_listen: Option<SocketAddr>,
    /// Public SSU2 address to publish in RouterInfo; port 0 uses bound port.
    pub ssu2_advertised: Option<SocketAddr>,
    /// Publish the SSU2 address in the local RouterInfo (`ssu2.published`).
    pub ssu2_published: bool,
    /// Configured IPv4/IPv6 SSU2 MTU (None means the built-in 1200-byte limit).
    pub ssu2_mtu4: Option<u16>,
    pub ssu2_mtu6: Option<u16>,
    /// Force the reported SSU2 reachability state to firewalled.
    pub ssu2_firewalled4: bool,
    pub ssu2_firewalled6: bool,
    pub padding: usize,
    pub max_connections: usize,
    pub handshake_timeout: Duration,
    pub idle_timeout: Duration,
    /// Periodic RouterInfo refresh interval; zero disables the timer.
    pub refresh_interval: Duration,
    /// Periodic local destination LeaseSet publication interval; zero disables.
    pub lease_set_publish_interval: Duration,
    /// Periodic NetDb cache checkpoint interval; zero disables the timer.
    pub cache_save_interval: Duration,
    /// Automatic destination IK initiation/reply retry interval; zero disables
    /// timed retransmission while the total handshake deadline still applies.
    pub destination_handshake_retry: Duration,
    /// Maximum lifetime of an unconfirmed destination IK handshake.
    pub destination_handshake_timeout: Duration,
    /// Outbound tunnel pool quantity; zero disables tunnel construction.
    pub tunnel_quantity: usize,
    /// Outbound tunnel hop count when tunnel_quantity is nonzero.
    pub tunnel_hops: usize,
    /// Inbound tunnel hop count; zero reuses tunnel_hops for compatibility.
    pub inbound_hops: usize,
    /// Accept inbound transit/endpoint tunnel builds and TunnelData.
    pub accept_transit: bool,
    /// Number of local inbound tunnels to build; zero disables inbound pools.
    pub inbound_quantity: usize,
    /// Opportunistically dial up to this many stored peers; zero disables.
    pub auto_dial: usize,
    /// Shared SIGTSTP/SIGCONT online state (1 online, 0 suspended); None
    /// leaves online state unchanged.
    pub sigtstp_state: Option<Arc<AtomicUsize>>,
    /// Main config file used for `RouterManager Reload`.
    pub config_path: Option<std::path::PathBuf>,
    /// Optional local offline GeoLite2 Country CSV directory.
    pub geoip_dir: Option<std::path::PathBuf>,
    /// Optional trusted SU3 signer certificate directory for runtime reseed.
    pub certs_dir: Option<std::path::PathBuf>,
}
impl Default for LiveSettings {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 0)),
            advertised: None,
            ntcp_enabled: true,
            ntcp_published: true,
            ssu2_listen: None,
            ssu2_advertised: None,
            ssu2_published: true,
            ssu2_mtu4: None,
            ssu2_mtu6: None,
            ssu2_firewalled4: false,
            ssu2_firewalled6: false,
            padding: 0,
            max_connections: 128,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(600),
            refresh_interval: Duration::from_secs(600),
            lease_set_publish_interval: Duration::from_secs(120),
            cache_save_interval: Duration::from_secs(300),
            destination_handshake_retry: Duration::from_secs(3),
            destination_handshake_timeout: Duration::from_secs(60),
            tunnel_quantity: 0,
            tunnel_hops: 0,
            inbound_hops: 0,
            accept_transit: false,
            inbound_quantity: 0,
            auto_dial: 0,
            sigtstp_state: None,
            config_path: None,
            geoip_dir: None,
            certs_dir: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedMessage {
    pub peer: RouterHash,
    pub kind: Kind,
    pub id: MessageId,
    pub expires: Timestamp,
    pub payload: Vec<u8>,
}

fn encode_b64(bytes: &[u8]) -> Result<String, LiveError> {
    let capacity = base64_encoded_len(bytes.len()).map_err(|_| LiveError::Address)?;
    let mut out = vec![0u8; capacity];
    let written = base64_encode(
        bytes,
        &mut out,
        Limits {
            input: bytes.len(),
            output: capacity,
        },
    )
    .map_err(|_| LiveError::Address)?;
    String::from_utf8(out[..written].to_vec()).map_err(|_| LiveError::Address)
}

fn b32_destination(hash: Hash32) -> Result<String, LiveError> {
    let mut out = [0u8; 60];
    let written = format_destination(
        &DestinationHash::from_bytes(*hash.as_bytes()),
        &mut out,
        Limits {
            input: 32,
            output: 60,
        },
    )
    .map_err(|_| LiveError::Address)?;
    String::from_utf8(out[..written].to_vec()).map_err(|_| LiveError::Address)
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn parse_hex_router(text: &str) -> Option<RouterHash> {
    if text.len() != 64 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(RouterHash::from_bytes(bytes))
}

fn config_view(config: &RouterConfig, path_configured: bool) -> Result<ConfigView, LiveError> {
    let mut trust_routers = Vec::with_capacity(config.trust_routers.len());
    for router in &config.trust_routers {
        trust_routers.push(encode_b64(router.as_bytes())?);
    }
    Ok(ConfigView {
        bandwidth_kbps: match config.bandwidth {
            ghosts_i2p_core::config::Bandwidth::Limited(kbps) => u64::from(kbps),
            ghosts_i2p_core::config::Bandwidth::Unlimited => 8192,
        },
        log_level: match config.log_level {
            ghosts_i2p_core::config::LogLevel::Debug => "debug",
            ghosts_i2p_core::config::LogLevel::Info => "info",
            ghosts_i2p_core::config::LogLevel::Warn => "warn",
            ghosts_i2p_core::config::LogLevel::Error => "error",
            ghosts_i2p_core::config::LogLevel::Critical => "critical",
            ghosts_i2p_core::config::LogLevel::None => "none",
        }
        .to_owned(),
        share: config.share,
        ntp_enabled: config.ntp_enabled,
        ntp_interval_hours: config.ntp_interval_hours,
        ntp_servers: config.ntp_servers.clone(),
        persist_profiles: config.persist_profiles,
        persist_addressbook: config.persist_addressbook,
        persist_netdb_interval_seconds: config.persist_netdb_interval_seconds,
        trust_enabled: config.trust_enabled,
        trust_hidden: config.trust_hidden,
        trust_routers,
        family: config.family.clone(),
        trust_family: config.trust_family.clone(),
        notransit: config.notransit,
        max_transit_tunnels: config.max_transit_tunnels,
        config_path_configured: path_configured,
        port: config.port,
        ipv4: config.ipv4,
        ipv6: config.ipv6,
        nat: config.nat,
        upnp_enabled: config.upnp_enabled,
        upnp_name: config.upnp_name.clone(),
        host: config
            .host
            .map(|host| match config.host_port {
                Some(port) => std::net::SocketAddr::new(host, port).to_string(),
                None => host.to_string(),
            })
            .unwrap_or_default(),
        ntcp2_enabled: config.ntcp2_enabled,
        ntcp2_published: config.ntcp2_published,
        ntcp2_port: config.ntcp2_port,
        ssu2_enabled: config.ssu2_enabled,
        ssu2_published: config.ssu2_published,
        ssu2_port: config.ssu2_port,
        ntp_from_peers: config.ntp_from_peers,
        addressbook_enabled: config.addressbook_enabled,
        httpproxy_enabled: config.httpproxy_enabled,
        httpproxy_address: config.httpproxy_address.to_string(),
        httpproxy_port: config.httpproxy_port,
        socksproxy_enabled: config.socksproxy_enabled,
        socksproxy_address: config.socksproxy_address.to_string(),
        socksproxy_port: config.socksproxy_port,
        http_enabled: config.http_enabled,
        http_address: config.http_address.to_string(),
        http_port: config.http_port,
        http_auth: config.http_auth,
        http_user: config.http_user.clone(),
        http_strict_headers: config.http_strict_headers,
        http_hostname: config.http_hostname.clone(),
        http_webroot: config.http_webroot.clone(),
        http_lang: config.http_lang.clone(),
        http_show_total_tcsr: config.http_show_total_tcsr,
        http_theme: config.http_theme.clone(),
        http_password_set: !config.http_pass.is_empty(),
        i2pcontrol_password_set: !config.i2pcontrol_password.is_empty(),
        sam_enabled: config.sam_enabled,
        sam_address: config.sam_address.to_string(),
        sam_port: config.sam_port,
        sam_udp_port: config.sam_udp_port,
        bob_enabled: config.bob_enabled,
        bob_address: config.bob_address.to_string(),
        bob_port: config.bob_port,
        i2cp_enabled: config.i2cp_enabled,
        i2cp_address: config.i2cp_address.to_string(),
        i2cp_port: config.i2cp_port,
        i2pcontrol_enabled: config.i2pcontrol_enabled,
        i2pcontrol_address: config.i2pcontrol_address.to_string(),
        i2pcontrol_port: config.i2pcontrol_port,
        i2pcontrol_cert: config
            .i2pcontrol_cert
            .to_str()
            .unwrap_or_default()
            .to_owned(),
        i2pcontrol_key: config
            .i2pcontrol_key
            .to_str()
            .unwrap_or_default()
            .to_owned(),
        certs_dir: config
            .certs_dir
            .as_ref()
            .and_then(|path| path.to_str())
            .unwrap_or_default()
            .to_owned(),
        precomputation_elgamal: config.precomputation_elgamal,
        floodfill: config.floodfill,
        exploratory_outbound_length: config.outbound_length,
        exploratory_outbound_quantity: config.outbound_quantity,
        exploratory_inbound_length: config.inbound_length,
        exploratory_inbound_quantity: config.inbound_quantity,
        httpproxy_inbound_length: config.httpproxy_destination.inbound.length,
        httpproxy_outbound_length: config.httpproxy_destination.outbound.length,
        httpproxy_inbound_quantity: config.httpproxy_destination.inbound.quantity,
        httpproxy_outbound_quantity: config.httpproxy_destination.outbound.quantity,
        httpproxy_profile: config.httpproxy_destination.profile,
        httpproxy_max_window: config.httpproxy_destination.max_window,
        httpproxy_close_idle_ms: config.httpproxy_close_idle_ms,
        httpproxy_new_dest_on_resume: config.httpproxy_new_dest_on_resume,
        socksproxy_inbound_length: config.socksproxy_destination.inbound.length,
        socksproxy_outbound_length: config.socksproxy_destination.outbound.length,
        socksproxy_inbound_quantity: config.socksproxy_destination.inbound.quantity,
        socksproxy_outbound_quantity: config.socksproxy_destination.outbound.quantity,
        socksproxy_profile: config.socksproxy_destination.profile,
        socksproxy_max_window: config.socksproxy_destination.max_window,
        socksproxy_close_idle_ms: config.socksproxy_close_idle_ms,
        socksproxy_new_dest_on_resume: config.socksproxy_new_dest_on_resume,
        shareddest_inbound_length: config.shareddest_destination.inbound.length,
        shareddest_outbound_length: config.shareddest_destination.outbound.length,
        shareddest_inbound_quantity: config.shareddest_destination.inbound.quantity,
        shareddest_outbound_quantity: config.shareddest_destination.outbound.quantity,
        shareddest_profile: config.shareddest_destination.profile,
    })
}

fn bandwidth_kbps(config: &RouterConfig) -> u64 {
    match config.bandwidth {
        ghosts_i2p_core::config::Bandwidth::Limited(kbps) => u64::from(kbps),
        ghosts_i2p_core::config::Bandwidth::Unlimited => 8192,
    }
}

fn build_transit(
    local: RouterHash,
    config: &RouterConfig,
    now: Monotonic,
) -> Result<Registry, LiveError> {
    if config.share == 0 || config.notransit {
        return Err(LiveError::Config);
    }
    let tunnels = usize::try_from(config.max_transit_tunnels).map_err(|_| LiveError::Config)?;
    if !(2..=25_000).contains(&tunnels) {
        return Err(LiveError::Config);
    }
    let per_peer = (tunnels / 8).clamp(1, 8);
    let cells_per_tunnel = (1_048_576 / tunnels).clamp(1, 1024);
    Ok(Registry::new(
        local,
        TransitPolicy {
            enabled: true,
            tunnels,
            per_peer,
            bytes_per_second: 1024 * 1024,
            peer_bytes_per_second: 64 * 1024,
            burst: 64 * 1024,
            cells_per_tunnel,
        },
        now,
    )?)
}

fn build_ntp_runtime(config: &RouterConfig) -> Result<Option<NtpRuntime>, LiveError> {
    if !config.ntp_enabled {
        return Ok(None);
    }
    let mut servers = Vec::new();
    for (index, text) in config.ntp_servers.iter().enumerate() {
        let endpoint = if let Ok(address) = text.parse::<SocketAddr>() {
            address
        } else {
            (text.as_str(), 123u16)
                .to_socket_addrs()
                .map_err(|_| LiveError::Config)?
                .next()
                .ok_or(LiveError::Config)?
        };
        servers.push(NtpServer {
            endpoint,
            source: index as u64,
        });
    }
    let interval = Duration::from_secs(u64::from(config.ntp_interval_hours) * 3600);
    let freshness = interval
        .min(Duration::from_secs(24 * 3600))
        .max(Duration::from_secs(600));
    let supervisor = NtpSupervisor::new(
        AdjustmentPolicy {
            max_offset_ms: 300_000,
            max_rtt: Duration::from_secs(3),
            freshness,
            quorum: 3,
            capacity: 16,
            max_spread_ms: 1_000,
        },
        &servers,
        interval,
        Duration::from_secs(30),
    )
    .map_err(|_| LiveError::Config)?;
    let bind = if config.ipv4 {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let socket = mio::net::UdpSocket::bind(bind)?;
    Ok(Some(NtpRuntime {
        supervisor,
        socket,
        last_tick: Instant::now(),
    }))
}

fn zombie_cleanup_allowed(threshold_micros: u32, success_micros: Option<u32>) -> bool {
    threshold_micros == 0 || success_micros.is_none_or(|rate| rate >= threshold_micros)
}

fn format_config_file(config: &RouterConfig) -> Option<String> {
    let mut out = String::new();
    out.push_str("# Ghosts-I2P main configuration (managed by daemon ConfigApply)\n");
    out.push_str(&format!("datadir={}\n", config.data_dir.to_str()?));
    if let Some(path) = &config.conf {
        out.push_str(&format!("conf={}\n", path.to_str()?));
    }
    out.push_str(&format!("family={}\n", config.family));
    out.push_str(&format!("service={}\n", config.service));
    out.push_str(&format!("reservedrange={}\n", config.reservedrange));
    out.push_str(&format!("insomnia={}\n", config.insomnia));
    out.push_str(&format!("close={}\n", config.close_action));
    if let Some(path) = &config.openbsd_pledge_file {
        out.push_str(&format!("openbsd.pledge_file={}\n", path.to_str()?));
    }
    if let Some(path) = &config.openbsd_unveil_file {
        out.push_str(&format!("openbsd.unveil_file={}\n", path.to_str()?));
    }
    out.push_str(&format!(
        "openbsd.unveil_enabled={}\n",
        config.openbsd_unveil_enabled
    ));
    out.push_str(&format!(
        "openbsd.pledge_enabled={}\n",
        config.openbsd_pledge_enabled
    ));
    out.push_str(&format!(
        "unix.handle_sigtstp={}\n",
        config.unix_handle_sigtstp
    ));
    out.push_str(&format!("floodfill={}\n", config.floodfill));
    if let Some(host) = config.host {
        if let Some(port) = config.host_port {
            out.push_str(&format!("host={}\n", std::net::SocketAddr::new(host, port)));
        } else {
            out.push_str(&format!("host={host}\n"));
        }
    }
    if let Some(address) = config.address4 {
        out.push_str(&format!("address4={address}\n"));
    }
    if let Some(address) = config.address6 {
        out.push_str(&format!("address6={address}\n"));
    }
    out.push_str(&format!("nat={}\n", config.nat));
    out.push_str(&format!("stan={}\n", config.stan));
    out.push_str(&format!("daemon={}\n", config.daemon));
    if let Some(path) = &config.tun_conf {
        out.push_str(&format!("tunconf={}\n", path.to_str()?));
    }
    if let Some(path) = &config.tunnels_dir {
        out.push_str(&format!("tunnelsdir={}\n", path.to_str()?));
    }
    out.push_str(&format!("netid={}\n", config.network_id));
    out.push_str(&format!("ipv4={}\n", config.ipv4));
    out.push_str(&format!("ipv6={}\n", config.ipv6));
    out.push_str(&format!("port={}\n", config.port));
    if let Some(ifname) = &config.ifname {
        out.push_str(&format!("ifname={ifname}\n"));
    }
    if let Some(ifname) = &config.ifname4 {
        out.push_str(&format!("ifname4={ifname}\n"));
    }
    if let Some(ifname) = &config.ifname6 {
        out.push_str(&format!("ifname6={ifname}\n"));
    }
    out.push_str(&format!("ntcp2.enabled={}\n", config.ntcp2_enabled));
    out.push_str(&format!("ntcp2.published={}\n", config.ntcp2_published));
    out.push_str(&format!("ntcp2.port={}\n", config.ntcp2_port));
    out.push_str(&format!("ntcp2.addressv6={}\n", config.ntcp2_addressv6));
    out.push_str(&format!("ntcp2.version={}\n", config.ntcp2_version));
    if let Some(proxy) = &config.ntcp2_proxy {
        out.push_str(&format!("ntcp2.proxy={proxy}\n"));
    }
    out.push_str(&format!("ssu2.enabled={}\n", config.ssu2_enabled));
    out.push_str(&format!("ssu2.published={}\n", config.ssu2_published));
    out.push_str(&format!("ssu2.port={}\n", config.ssu2_port));
    out.push_str(&format!("ssu2.mtu4={}\n", config.ssu2_mtu4));
    out.push_str(&format!("ssu2.mtu6={}\n", config.ssu2_mtu6));
    out.push_str(&format!("ssu2.firewalled4={}\n", config.ssu2_firewalled4));
    out.push_str(&format!("ssu2.firewalled6={}\n", config.ssu2_firewalled6));
    out.push_str(&format!("ssu2.version={}\n", config.ssu2_version));
    if let Some(proxy) = &config.ssu2_proxy {
        out.push_str(&format!("ssu2.proxy={proxy}\n"));
    }
    out.push_str(&format!(
        "loglevel={}\n",
        match config.log_level {
            ghosts_i2p_core::config::LogLevel::Debug => "debug",
            ghosts_i2p_core::config::LogLevel::Info => "info",
            ghosts_i2p_core::config::LogLevel::Warn => "warn",
            ghosts_i2p_core::config::LogLevel::Error => "error",
            ghosts_i2p_core::config::LogLevel::Critical => "critical",
            ghosts_i2p_core::config::LogLevel::None => "none",
        }
    ));
    if let Some(path) = &config.log_file {
        out.push_str(&format!("logfile={}\n", path.to_str()?));
    }
    out.push_str(&format!("logclftime={}\n", config.log_clftime));
    match config.log_destination {
        ghosts_i2p_core::config::LogDestination::Default => {}
        ghosts_i2p_core::config::LogDestination::Stdout => out.push_str("log=stdout\n"),
        ghosts_i2p_core::config::LogDestination::File => out.push_str("log=file\n"),
        ghosts_i2p_core::config::LogDestination::Syslog => out.push_str("log=syslog\n"),
    }
    if let Some(path) = &config.pid_file {
        out.push_str(&format!("pidfile={}\n", path.to_str()?));
    }
    out.push_str(&format!("upnp.enabled={}\n", config.upnp_enabled));
    out.push_str(&format!("upnp.name={}\n", config.upnp_name));
    out.push_str(&format!(
        "addressbook.enabled={}\n",
        config.addressbook_enabled
    ));
    out.push_str(&format!(
        "addressbook.defaulturl={}\n",
        config.addressbook_default_url.as_deref().unwrap_or("")
    ));
    out.push_str(&format!(
        "addressbook.subscriptions={}\n",
        config.addressbook_subscriptions.join(",")
    ));
    if let Some(path) = &config.addressbook_hostsfile {
        out.push_str(&format!("addressbook.hostsfile={}\n", path.to_str()?));
    }
    out.push_str(&format!("sam.enabled={}\n", config.sam_enabled));
    out.push_str(&format!("sam.address={}\n", config.sam_address));
    out.push_str(&format!("sam.port={}\n", config.sam_port));
    out.push_str(&format!("sam.portudp={}\n", config.sam_udp_port));
    out.push_str(&format!("bob.enabled={}\n", config.bob_enabled));
    out.push_str(&format!("bob.address={}\n", config.bob_address));
    out.push_str(&format!("bob.port={}\n", config.bob_port));
    out.push_str(&format!("i2cp.enabled={}\n", config.i2cp_enabled));
    out.push_str(&format!("i2cp.address={}\n", config.i2cp_address));
    out.push_str(&format!("i2cp.port={}\n", config.i2cp_port));
    out.push_str(&format!("sam.singlethread={}\n", config.sam_singlethread));
    out.push_str(&format!("i2cp.singlethread={}\n", config.i2cp_singlethread));
    out.push_str(&format!(
        "i2cp.inboundlimit={}\n",
        config.i2cp_inbound_limit
    ));
    out.push_str(&format!(
        "i2cp.outboundlimit={}\n",
        config.i2cp_outbound_limit
    ));
    out.push_str(&format!(
        "i2pcontrol.enabled={}\n",
        config.i2pcontrol_enabled
    ));
    out.push_str(&format!(
        "i2pcontrol.address={}\n",
        config.i2pcontrol_address
    ));
    out.push_str(&format!("i2pcontrol.port={}\n", config.i2pcontrol_port));
    out.push_str(&format!(
        "i2pcontrol.password={}\n",
        config.i2pcontrol_password
    ));
    out.push_str(&format!(
        "i2pcontrol.cert={}\n",
        config.i2pcontrol_cert.to_str()?
    ));
    out.push_str(&format!(
        "i2pcontrol.key={}\n",
        config.i2pcontrol_key.to_str()?
    ));
    out.push_str(&format!("httpproxy.enabled={}\n", config.httpproxy_enabled));
    out.push_str(&format!("httpproxy.address={}\n", config.httpproxy_address));
    out.push_str(&format!("httpproxy.port={}\n", config.httpproxy_port));
    out.push_str(&format!(
        "socksproxy.enabled={}\n",
        config.socksproxy_enabled
    ));
    out.push_str(&format!(
        "socksproxy.address={}\n",
        config.socksproxy_address
    ));
    out.push_str(&format!("socksproxy.port={}\n", config.socksproxy_port));
    out.push_str(&format!("http.enabled={}\n", config.http_enabled));
    out.push_str(&format!("http.address={}\n", config.http_address));
    out.push_str(&format!("http.port={}\n", config.http_port));
    out.push_str(&format!("http.auth={}\n", config.http_auth));
    out.push_str(&format!("http.user={}\n", config.http_user));
    out.push_str(&format!("http.pass={}\n", config.http_pass));
    out.push_str(&format!(
        "http.strictheaders={}\n",
        config.http_strict_headers
    ));
    out.push_str(&format!("http.hostname={}\n", config.http_hostname));
    out.push_str(&format!("http.webroot={}\n", config.http_webroot));
    out.push_str(&format!("http.lang={}\n", config.http_lang));
    out.push_str(&format!(
        "http.showTotalTCSR={}\n",
        config.http_show_total_tcsr
    ));
    out.push_str(&format!("http.theme={}\n", config.http_theme));
    for (prefix, signaturetype, lease_set_type, lease_set_enc_type, lease_set_priv_key) in [
        (
            "httpproxy",
            config.httpproxy_signaturetype,
            config.httpproxy_lease_set_type,
            &config.httpproxy_lease_set_enc_type,
            &config.httpproxy_lease_set_priv_key,
        ),
        (
            "socksproxy",
            config.socksproxy_signaturetype,
            config.socksproxy_lease_set_type,
            &config.socksproxy_lease_set_enc_type,
            &config.socksproxy_lease_set_priv_key,
        ),
    ] {
        out.push_str(&format!("{prefix}.signaturetype={signaturetype}\n"));
        out.push_str(&format!("{prefix}.i2cp.leaseSetType={lease_set_type}\n"));
        out.push_str(&format!(
            "{prefix}.i2cp.leaseSetEncType={lease_set_enc_type}\n"
        ));
        out.push_str(&format!(
            "{prefix}.i2cp.leaseSetPrivKey={lease_set_priv_key}\n"
        ));
    }
    out.push_str(&format!("httpproxy.keys={}\n", config.httpproxy_keys));
    if let Some(outproxy) = &config.httpproxy_outproxy {
        out.push_str(&format!("httpproxy.outproxy={outproxy}\n"));
    }
    out.push_str(&format!("socksproxy.keys={}\n", config.socksproxy_keys));
    out.push_str(&format!(
        "socksproxy.outproxy.enabled={}\n",
        config.socksproxy_outproxy_enabled
    ));
    out.push_str(&format!(
        "socksproxy.outproxy={}\n",
        config.socksproxy_outproxy
    ));
    out.push_str(&format!(
        "socksproxy.outproxyport={}\n",
        config.socksproxy_outproxy_port
    ));
    out.push_str(&format!(
        "httpproxy.addresshelper={}\n",
        config.httpproxy_addresshelper
    ));
    out.push_str(&format!(
        "httpproxy.senduseragent={}\n",
        config.httpproxy_senduseragent
    ));
    for (prefix, options) in [
        ("httpproxy", &config.httpproxy_destination),
        ("socksproxy", &config.socksproxy_destination),
    ] {
        out.push_str(&format!(
            "{prefix}.inbound.length={}\n",
            options.inbound.length
        ));
        out.push_str(&format!(
            "{prefix}.outbound.length={}\n",
            options.outbound.length
        ));
        out.push_str(&format!(
            "{prefix}.inbound.quantity={}\n",
            options.inbound.quantity
        ));
        out.push_str(&format!(
            "{prefix}.outbound.quantity={}\n",
            options.outbound.quantity
        ));
        out.push_str(&format!(
            "{prefix}.inbound.lengthVariance={}\n",
            options.inbound.variance
        ));
        out.push_str(&format!(
            "{prefix}.outbound.lengthVariance={}\n",
            options.outbound.variance
        ));
        out.push_str(&format!(
            "{prefix}.latency.min={}\n",
            options.min_latency_ms
        ));
        out.push_str(&format!(
            "{prefix}.latency.max={}\n",
            options.max_latency_ms
        ));
        out.push_str(&format!(
            "{prefix}.i2p.streaming.maxOutboundSpeed={}\n",
            options.max_outbound_speed
        ));
        out.push_str(&format!(
            "{prefix}.i2p.streaming.maxInboundSpeed={}\n",
            options.max_inbound_speed
        ));
        out.push_str(&format!(
            "{prefix}.i2p.streaming.profile={}\n",
            options.profile
        ));
        out.push_str(&format!(
            "{prefix}.i2p.streaming.maxWindowSize={}\n",
            options.max_window
        ));
    }
    out.push_str(&format!(
        "httpproxy.i2cp.closeIdleTime={}\n",
        config.httpproxy_close_idle_ms
    ));
    out.push_str(&format!(
        "httpproxy.i2cp.newDestOnResume={}\n",
        config.httpproxy_new_dest_on_resume
    ));
    out.push_str(&format!(
        "socksproxy.i2cp.closeIdleTime={}\n",
        config.socksproxy_close_idle_ms
    ));
    out.push_str(&format!(
        "socksproxy.i2cp.newDestOnResume={}\n",
        config.socksproxy_new_dest_on_resume
    ));
    out.push_str(&format!(
        "shareddest.inbound.length={}\n",
        config.shareddest_destination.inbound.length
    ));
    out.push_str(&format!(
        "shareddest.outbound.length={}\n",
        config.shareddest_destination.outbound.length
    ));
    out.push_str(&format!(
        "shareddest.inbound.quantity={}\n",
        config.shareddest_destination.inbound.quantity
    ));
    out.push_str(&format!(
        "shareddest.outbound.quantity={}\n",
        config.shareddest_destination.outbound.quantity
    ));
    out.push_str(&format!(
        "shareddest.i2cp.leaseSetType={}\n",
        config.shareddest_lease_set_type
    ));
    out.push_str(&format!(
        "shareddest.i2cp.leaseSetEncType={}\n",
        config.shareddest_lease_set_enc_type
    ));
    out.push_str(&format!(
        "shareddest.i2p.streaming.profile={}\n",
        config.shareddest_destination.profile
    ));
    out.push_str(&format!("bandwidth={}\n", bandwidth_kbps(config)));
    out.push_str(&format!("share={}\n", config.share));
    out.push_str(&format!("notransit={}\n", config.notransit));
    out.push_str(&format!(
        "limits.transittunnels={}\n",
        config.max_transit_tunnels
    ));
    out.push_str(&format!("limits.coresize={}\n", config.limits_coresize));
    out.push_str(&format!("limits.openfiles={}\n", config.limits_openfiles));
    out.push_str(&format!(
        "limits.zombies={}\n",
        ghosts_i2p_core::config::format_percent_micros(config.limits_zombies_micros)
    ));
    out.push_str(&format!(
        "exploratory.outbound.length={}\n",
        config.outbound_length
    ));
    out.push_str(&format!(
        "exploratory.outbound.quantity={}\n",
        config.outbound_quantity
    ));
    out.push_str(&format!(
        "exploratory.inbound.length={}\n",
        config.inbound_length
    ));
    out.push_str(&format!(
        "exploratory.inbound.quantity={}\n",
        config.inbound_quantity
    ));
    out.push_str("reseed.verify=true\n");
    if let Some(path) = &config.certs_dir {
        out.push_str(&format!("certsdir={}\n", path.to_str()?));
    }
    if let Some(file) = &config.reseed_file {
        out.push_str(&format!("reseed.file={}\n", file));
    }
    if let Some(file) = &config.reseed_zipfile {
        out.push_str(&format!("reseed.zipfile={}\n", file.to_str()?));
    }
    if let Some(proxy) = &config.reseed_proxy {
        out.push_str(&format!("reseed.proxy={}\n", proxy));
    }
    out.push_str(&format!("reseed.threshold={}\n", config.reseed_threshold));
    out.push_str(&format!(
        "reseed.followredirect={}\n",
        config.reseed_follow_redirects
    ));
    out.push_str(&format!("reseed.urls={}\n", config.reseed_urls.join(",")));
    out.push_str(&format!(
        "reseed.yggurls={}\n",
        config.reseed_ygg_urls.join(",")
    ));
    out.push_str(&format!("persist.profiles={}\n", config.persist_profiles));
    out.push_str(&format!(
        "persist.addressbook={}\n",
        config.persist_addressbook
    ));
    out.push_str(&format!(
        "persist.netdbinterval={}\n",
        config.persist_netdb_interval_seconds
    ));
    out.push_str(&format!("trust.enabled={}\n", config.trust_enabled));
    out.push_str(&format!("trust.hidden={}\n", config.trust_hidden));
    out.push_str(&format!("trust.family={}\n", config.trust_family));
    if !config.trust_routers.is_empty() {
        let mut list = Vec::with_capacity(config.trust_routers.len());
        for hash in &config.trust_routers {
            list.push(encode_b64(hash.as_bytes()).ok()?);
        }
        out.push_str(&format!("trust.routers={}\n", list.join(",")));
    }
    out.push_str(&format!(
        "precomputation.elgamal={}\n",
        config.precomputation_elgamal
    ));
    out.push_str(&format!(
        "meshnets.yggdrasil={}\n",
        config.meshnets_yggdrasil
    ));
    if let Some(address) = config.meshnets_yggaddress {
        out.push_str(&format!("meshnets.yggaddress={address}\n"));
    }
    out.push_str(&format!("nettime.enabled={}\n", config.ntp_enabled));
    out.push_str(&format!("nettime.frompeers={}\n", config.ntp_from_peers));
    out.push_str(&format!(
        "nettime.ntpservers={}\n",
        config.ntp_servers.join(",")
    ));
    out.push_str(&format!(
        "nettime.ntpsyncinterval={}\n",
        config.ntp_interval_hours
    ));
    RouterConfig::load(&out, &[], ghosts_i2p_core::config::ParseLimits::default())
        .ok()
        .filter(|parsed| {
            parsed.data_dir == config.data_dir
                && parsed.conf == config.conf
                && parsed.family == config.family
                && parsed.service == config.service
                && parsed.reservedrange == config.reservedrange
                && parsed.insomnia == config.insomnia
                && parsed.close_action == config.close_action
                && parsed.openbsd_pledge_file == config.openbsd_pledge_file
                && parsed.openbsd_unveil_file == config.openbsd_unveil_file
                && parsed.openbsd_unveil_enabled == config.openbsd_unveil_enabled
                && parsed.openbsd_pledge_enabled == config.openbsd_pledge_enabled
                && parsed.unix_handle_sigtstp == config.unix_handle_sigtstp
                && parsed.floodfill == config.floodfill
                && parsed.host == config.host
                && parsed.host_port == config.host_port
                && parsed.address4 == config.address4
                && parsed.address6 == config.address6
                && parsed.nat == config.nat
                && parsed.stan == config.stan
                && parsed.daemon == config.daemon
                && parsed.tun_conf == config.tun_conf
                && parsed.tunnels_dir == config.tunnels_dir
                && parsed.certs_dir == config.certs_dir
                && parsed.reseed_file == config.reseed_file
                && parsed.reseed_zipfile == config.reseed_zipfile
                && parsed.reseed_proxy == config.reseed_proxy
                && parsed.reseed_threshold == config.reseed_threshold
                && parsed.reseed_urls == config.reseed_urls
                && parsed.reseed_ygg_urls == config.reseed_ygg_urls
                && parsed.reseed_follow_redirects == config.reseed_follow_redirects
                && parsed.network_id == config.network_id
                && parsed.ipv4 == config.ipv4
                && parsed.ipv6 == config.ipv6
                && parsed.port == config.port
                && parsed.ifname == config.ifname
                && parsed.ifname4 == config.ifname4
                && parsed.ifname6 == config.ifname6
                && parsed.ntcp2_enabled == config.ntcp2_enabled
                && parsed.ntcp2_published == config.ntcp2_published
                && parsed.ntcp2_port == config.ntcp2_port
                && parsed.ntcp2_addressv6 == config.ntcp2_addressv6
                && parsed.ntcp2_version == config.ntcp2_version
                && parsed.ntcp2_proxy == config.ntcp2_proxy
                && parsed.ssu2_enabled == config.ssu2_enabled
                && parsed.ssu2_published == config.ssu2_published
                && parsed.ssu2_port == config.ssu2_port
                && parsed.ssu2_mtu4 == config.ssu2_mtu4
                && parsed.ssu2_mtu6 == config.ssu2_mtu6
                && parsed.ssu2_firewalled4 == config.ssu2_firewalled4
                && parsed.ssu2_firewalled6 == config.ssu2_firewalled6
                && parsed.ssu2_proxy == config.ssu2_proxy
                && parsed.ssu2_version == config.ssu2_version
                && parsed.log_level == config.log_level
                && parsed.log_file == config.log_file
                && parsed.log_destination == config.log_destination
                && parsed.log_clftime == config.log_clftime
                && parsed.pid_file == config.pid_file
                && parsed.upnp_enabled == config.upnp_enabled
                && parsed.upnp_name == config.upnp_name
                && parsed.addressbook_enabled == config.addressbook_enabled
                && parsed.addressbook_default_url == config.addressbook_default_url
                && parsed.addressbook_subscriptions == config.addressbook_subscriptions
                && parsed.addressbook_hostsfile == config.addressbook_hostsfile
                && parsed.sam_enabled == config.sam_enabled
                && parsed.sam_address == config.sam_address
                && parsed.sam_port == config.sam_port
                && parsed.sam_udp_port == config.sam_udp_port
                && parsed.bob_enabled == config.bob_enabled
                && parsed.bob_address == config.bob_address
                && parsed.bob_port == config.bob_port
                && parsed.i2cp_enabled == config.i2cp_enabled
                && parsed.i2cp_address == config.i2cp_address
                && parsed.i2cp_port == config.i2cp_port
                && parsed.sam_singlethread == config.sam_singlethread
                && parsed.i2cp_singlethread == config.i2cp_singlethread
                && parsed.i2cp_inbound_limit == config.i2cp_inbound_limit
                && parsed.i2cp_outbound_limit == config.i2cp_outbound_limit
                && parsed.i2pcontrol_enabled == config.i2pcontrol_enabled
                && parsed.i2pcontrol_address == config.i2pcontrol_address
                && parsed.i2pcontrol_port == config.i2pcontrol_port
                && parsed.i2pcontrol_password == config.i2pcontrol_password
                && parsed.i2pcontrol_cert == config.i2pcontrol_cert
                && parsed.i2pcontrol_key == config.i2pcontrol_key
                && parsed.httpproxy_enabled == config.httpproxy_enabled
                && parsed.httpproxy_address == config.httpproxy_address
                && parsed.httpproxy_port == config.httpproxy_port
                && parsed.socksproxy_enabled == config.socksproxy_enabled
                && parsed.socksproxy_address == config.socksproxy_address
                && parsed.socksproxy_port == config.socksproxy_port
                && parsed.http_enabled == config.http_enabled
                && parsed.http_address == config.http_address
                && parsed.http_port == config.http_port
                && parsed.http_auth == config.http_auth
                && parsed.http_user == config.http_user
                && parsed.http_pass == config.http_pass
                && parsed.http_strict_headers == config.http_strict_headers
                && parsed.http_hostname == config.http_hostname
                && parsed.http_webroot == config.http_webroot
                && parsed.http_lang == config.http_lang
                && parsed.http_show_total_tcsr == config.http_show_total_tcsr
                && parsed.http_theme == config.http_theme
                && parsed.httpproxy_signaturetype == config.httpproxy_signaturetype
                && parsed.httpproxy_lease_set_type == config.httpproxy_lease_set_type
                && parsed.httpproxy_lease_set_enc_type == config.httpproxy_lease_set_enc_type
                && parsed.httpproxy_lease_set_priv_key == config.httpproxy_lease_set_priv_key
                && parsed.httpproxy_keys == config.httpproxy_keys
                && parsed.httpproxy_outproxy == config.httpproxy_outproxy
                && parsed.socksproxy_keys == config.socksproxy_keys
                && parsed.socksproxy_outproxy_enabled == config.socksproxy_outproxy_enabled
                && parsed.socksproxy_outproxy == config.socksproxy_outproxy
                && parsed.socksproxy_outproxy_port == config.socksproxy_outproxy_port
                && parsed.httpproxy_addresshelper == config.httpproxy_addresshelper
                && parsed.httpproxy_senduseragent == config.httpproxy_senduseragent
                && parsed.httpproxy_destination == config.httpproxy_destination
                && parsed.httpproxy_close_idle_ms == config.httpproxy_close_idle_ms
                && parsed.httpproxy_new_dest_on_resume == config.httpproxy_new_dest_on_resume
                && parsed.socksproxy_signaturetype == config.socksproxy_signaturetype
                && parsed.socksproxy_lease_set_type == config.socksproxy_lease_set_type
                && parsed.socksproxy_lease_set_enc_type == config.socksproxy_lease_set_enc_type
                && parsed.socksproxy_lease_set_priv_key == config.socksproxy_lease_set_priv_key
                && parsed.socksproxy_destination == config.socksproxy_destination
                && parsed.socksproxy_close_idle_ms == config.socksproxy_close_idle_ms
                && parsed.socksproxy_new_dest_on_resume == config.socksproxy_new_dest_on_resume
                && parsed.shareddest_destination == config.shareddest_destination
                && parsed.shareddest_lease_set_type == config.shareddest_lease_set_type
                && parsed.shareddest_lease_set_enc_type == config.shareddest_lease_set_enc_type
                && parsed.bandwidth == config.bandwidth
                && parsed.share == config.share
                && parsed.notransit == config.notransit
                && parsed.max_transit_tunnels == config.max_transit_tunnels
                && parsed.limits_coresize == config.limits_coresize
                && parsed.limits_openfiles == config.limits_openfiles
                && parsed.limits_zombies_micros == config.limits_zombies_micros
                && parsed.ntp_enabled == config.ntp_enabled
                && parsed.ntp_from_peers == config.ntp_from_peers
                && parsed.persist_profiles == config.persist_profiles
                && parsed.persist_addressbook == config.persist_addressbook
                && parsed.persist_netdb_interval_seconds == config.persist_netdb_interval_seconds
                && parsed.trust_enabled == config.trust_enabled
                && parsed.trust_hidden == config.trust_hidden
                && parsed.trust_family == config.trust_family
                && parsed.trust_routers == config.trust_routers
                && parsed.ntp_servers == config.ntp_servers
                && parsed.ntp_interval_hours == config.ntp_interval_hours
                && parsed.outbound_length == config.outbound_length
                && parsed.outbound_quantity == config.outbound_quantity
                && parsed.inbound_length == config.inbound_length
                && parsed.inbound_quantity == config.inbound_quantity
                && parsed.precomputation_elgamal == config.precomputation_elgamal
                && parsed.meshnets_yggdrasil == config.meshnets_yggdrasil
                && parsed.meshnets_yggaddress == config.meshnets_yggaddress
        })
        .map(|_| out)
}

fn tunnel_section_statuses(
    parsed: &ghosts_i2p_core::config::ParsedTunnels,
) -> Vec<TunnelConfigSectionStatus> {
    let key_label = |keys: &str| {
        if keys == "shareddest" || keys.starts_with("transient") {
            keys.to_owned()
        } else {
            "keyfile".to_owned()
        }
    };
    let mut sections = Vec::new();
    for spec in &parsed.tcp {
        let keys = key_label(&spec.keys);
        let options = &spec.destination_options;
        let summary = if spec.server {
            let acl = match &spec.access {
                ghosts_i2p_core::config::AccessPolicy::Unrestricted => "open".to_owned(),
                ghosts_i2p_core::config::AccessPolicy::AllowList(peers) => {
                    format!("allowlist:{}", peers.len())
                }
            };
            format!(
                "server {}:{} <- {}:{} keys={keys} hops={}/{} qty={}/{} profile={} window={} acl={acl}",
                spec.address,
                spec.inbound_port,
                spec.endpoint,
                spec.port,
                options.inbound.length,
                options.outbound.length,
                options.inbound.quantity,
                options.outbound.quantity,
                options.profile,
                options.max_window
            )
        } else {
            format!(
                "client {}:{} -> {}:{} keys={keys} hops={}/{} qty={}/{} profile={} window={} idle={}ms newDest={}",
                spec.address,
                spec.port,
                spec.endpoint,
                spec.destination_port,
                options.inbound.length,
                options.outbound.length,
                options.inbound.quantity,
                options.outbound.quantity,
                options.profile,
                options.max_window,
                spec.close_idle_ms,
                spec.new_destination_on_resume
            )
        };
        sections.push(TunnelConfigSectionStatus {
            name: spec.name.clone(),
            kind: if spec.server { "server" } else { "client" }.to_owned(),
            summary,
        });
    }
    for spec in &parsed.torrents {
        sections.push(TunnelConfigSectionStatus {
            name: spec.name.clone(),
            kind: "torrents".to_owned(),
            summary: "torrents section (managed separately)".to_owned(),
        });
    }
    sections.sort_by(|a, b| (&a.kind, &a.name).cmp(&(&b.kind, &b.name)));
    if sections.len() > 64 {
        sections.truncate(64);
    }
    sections
}

fn tunnel_config_view_from_parsed(
    parsed: &ghosts_i2p_core::config::ParsedTunnels,
    configured: bool,
) -> TunnelConfigView {
    TunnelConfigView {
        configured,
        sections: tunnel_section_statuses(parsed),
        last_ok: None,
        last_message: String::new(),
    }
}

fn read_tunnel_config_text(path: &std::path::Path) -> Result<String, String> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() || metadata.len() > 512 * 1024 {
                return Err("invalid tunnel config file".to_owned());
            }
            std::fs::read_to_string(path).map_err(|_| "cannot read tunnel config file".to_owned())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(_) => Err("cannot read tunnel config file".to_owned()),
    }
}

fn tunnel_config_view_from_path(path: Option<&std::path::Path>) -> TunnelConfigView {
    let Some(path) = path else {
        return TunnelConfigView::default();
    };
    match read_tunnel_config_text(path).and_then(|text| {
        parse_tunnels_config(&text, ParseLimits::default())
            .map_err(|_| "tunnel config parse failed".to_owned())
    }) {
        Ok(parsed) => tunnel_config_view_from_parsed(&parsed, true),
        Err(message) => TunnelConfigView {
            configured: true,
            sections: Vec::new(),
            last_ok: Some(false),
            last_message: message,
        },
    }
}

fn splice_tunnel_section(
    text: &str,
    name: &str,
    block: Option<&str>,
    allow_append: bool,
) -> Result<String, String> {
    let mut out = String::new();
    let mut found = false;
    let mut skip = false;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let section = &trimmed[1..trimmed.len() - 1];
            if section == name {
                found = true;
                skip = true;
                if let Some(block) = block {
                    out.push_str(block);
                    if !out.ends_with('\n') {
                        out.push('\n');
                    }
                }
                continue;
            }
            skip = false;
        }
        if !skip {
            out.push_str(line);
        }
    }
    if !found {
        if !allow_append {
            return Err("tunnel section not found".to_owned());
        }
        if let Some(block) = block {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(block);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
    }
    Ok(out)
}

fn format_tunnel_section(
    input: &crate::control::TunnelSectionInput,
    existing_keys: Option<&str>,
) -> Result<String, String> {
    let keys = if input.keys.is_empty() {
        match existing_keys {
            Some(keys) if !keys.is_empty() => keys.to_owned(),
            _ if input.kind == "client" => "transient".to_owned(),
            _ => return Err("Keys is required for a server section".to_owned()),
        }
    } else {
        input.keys.clone()
    };
    let mut out = format!("[{}]\n", input.name);
    if input.kind == "client" {
        out.push_str(&format!(
            "type=client\ndestination={}\nport={}\ndestinationport={}\nkeys={keys}\naddress={}\ni2cp.closeIdleTime={}\ni2cp.newDestOnResume={}\n",
            input.endpoint,
            input.listen_port,
            input.endpoint_port,
            input.address,
            input.close_idle_ms,
            input.new_dest_on_resume
        ));
    } else {
        out.push_str(&format!(
            "type=server\nhost={}\nport={}\ninport={}\nkeys={keys}\naddress={}\n",
            input.endpoint, input.endpoint_port, input.listen_port, input.address
        ));
        if !input.accesslist.is_empty() {
            out.push_str(&format!("accesslist={}\n", input.accesslist.join(",")));
        }
    }
    out.push_str(&format!(
        "inbound.length={}\noutbound.length={}\ninbound.quantity={}\noutbound.quantity={}\ni2p.streaming.profile={}\ni2p.streaming.maxWindowSize={}\n",
        input.inbound_length,
        input.outbound_length,
        input.inbound_quantity,
        input.outbound_quantity,
        input.profile,
        input.max_window
    ));
    for line in input.extra.lines() {
        let line = line.trim();
        if !line.is_empty() {
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok(out)
}

fn write_config_file(path: &std::path::Path, text: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let parent = path
        .parent()
        .ok_or_else(|| "cannot write config file".to_owned())?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "cannot write config file".to_owned())?;
    let tmp = parent.join(format!(".{name}.tmp.{}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
        .map_err(|_| "cannot write config file".to_owned())?;
    std::io::Write::write_all(&mut file, text.as_bytes())
        .map_err(|_| "cannot write config file".to_owned())?;
    let _ = file.sync_all();
    drop(file);
    let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    std::fs::rename(&tmp, path).map_err(|_| {
        let _ = std::fs::remove_file(&tmp);
        "cannot replace config file".to_owned()
    })
}

fn router_has_valid_ntcp2_address(
    descriptor: &[u8],
    static_key: [u8; 32],
    now: Timestamp,
    check_reserved: bool,
) -> Result<bool, LiveError> {
    let info = RouterInfo::parse(descriptor)?;
    let expected = encode_b64(&static_key)?;
    for address in info.addresses() {
        if address.transport != ghosts_i2p_protocol::router_info::Transport::Ntcp2 {
            continue;
        }
        if address.options.get("s").copied() != Some(expected.as_str()) {
            continue;
        }
        if !address.options.contains_key("i") {
            continue;
        }
        if address
            .check_with_reserved_policy(now, check_reserved)
            .is_ok()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn existing_live_address(
    info: &RouterInfo<'_>,
    ssu2: bool,
    static_b64: &str,
    now: Timestamp,
    check_reserved: bool,
) -> Option<(String, String, String)> {
    info.addresses().iter().find_map(|address| {
        let matches_transport = if ssu2 {
            address.transport == Transport::Ssu2
        } else {
            address.transport == Transport::Ntcp2
        };
        if !matches_transport
            || address.options.get("s").copied() != Some(static_b64)
            || address
                .check_with_reserved_policy(now, check_reserved)
                .is_err()
        {
            return None;
        }
        Some((
            (*address.options.get("host")?).to_owned(),
            (*address.options.get("port")?).to_owned(),
            (*address.options.get("i")?).to_owned(),
        ))
    })
}

fn local_yggdrasil_address() -> Option<std::net::Ipv6Addr> {
    nix::ifaddrs::getifaddrs()
        .ok()?
        .filter_map(|entry| {
            let address = entry.address?;
            let v6 = address.as_sockaddr_in6()?.ip();
            ghosts_i2p_core::config::is_yggdrasil_ipv6(v6).then_some(v6)
        })
        .next()
}

fn ensure_selected_addresses(
    router: &mut Router,
    ntcp: Option<(IpAddr, u16)>,
    ntcp_stub_caps: Option<&str>,
    ssu2: Option<(IpAddr, u16, u16)>,
    ssu2_stub_caps: Option<&str>,
    ntcp_mesh: Option<std::net::Ipv6Addr>,
    now: Timestamp,
    check_reserved: bool,
) -> Result<Vec<u8>, LiveError> {
    if ntcp.is_none() && ssu2.is_none() && ntcp_stub_caps.is_none() && ssu2_stub_caps.is_none() {
        // Leave an existing addressless unpublished descriptor unchanged.
        let descriptor = router.descriptor()?.to_vec();
        let info = RouterInfo::parse(&descriptor)?;
        if info.addresses().is_empty() {
            return Ok(descriptor);
        }
    }
    if ntcp.is_some_and(|(_, port)| port == 0) || ssu2.is_some_and(|(_, port, _)| port == 0) {
        return Err(LiveError::Address);
    }
    let descriptor = router.descriptor()?.to_vec();
    let info = RouterInfo::parse(&descriptor)?;
    let static_key = *router.encryption_key().public_key().as_bytes();
    let s_b64 = encode_b64(&static_key)?;
    let find_key = |ssu2: bool| -> Option<String> {
        info.addresses().iter().find_map(|address| {
            let matches_transport = if ssu2 {
                address.transport == Transport::Ssu2
            } else {
                address.transport == Transport::Ntcp2
            };
            if !matches_transport
                || address.options.get("s").copied() != Some(s_b64.as_str())
                || address
                    .check_with_reserved_policy(now, check_reserved)
                    .is_err()
            {
                return None;
            }
            address.options.get("i").map(|value| (*value).to_owned())
        })
    };
    let ntcp_host_s = ntcp.map(|(host, _)| host.to_string());
    let ntcp_port_s = ntcp.map(|(_, port)| port.to_string());
    let ntcp_i = match ntcp {
        Some(_) => Some(match find_key(false) {
            Some(key) => key,
            None => {
                let iv: [u8; 16] = ghosts_i2p_crypto::modern::rng::random_array()
                    .map_err(|_| LiveError::Address)?;
                encode_b64(&iv)?
            }
        }),
        None => None,
    };
    let ntcp_mesh_host_s = ntcp_mesh.map(|host| host.to_string());
    let ssu2_host_s = ssu2.map(|(host, _, _)| host.to_string());
    let ssu2_port_s = ssu2.map(|(_, port, _)| port.to_string());
    let ssu2_mtu_s = ssu2.and_then(|(_, _, mtu)| (mtu != 0).then(|| mtu.to_string()));
    let ssu2_i = match ssu2 {
        Some(_) => Some(match find_key(true) {
            Some(key) => key,
            None => {
                let intro: [u8; 32] = ghosts_i2p_crypto::modern::rng::random_array()
                    .map_err(|_| LiveError::Address)?;
                encode_b64(&intro)?
            }
        }),
        None if ssu2_stub_caps.is_some() => Some(match find_key(true) {
            Some(key) => key,
            None => {
                let intro: [u8; 32] = ghosts_i2p_crypto::modern::rng::random_array()
                    .map_err(|_| LiveError::Address)?;
                encode_b64(&intro)?
            }
        }),
        None => None,
    };
    let mut addresses = Vec::new();
    if let (Some(host), Some(port), Some(i)) = (&ntcp_host_s, &ntcp_port_s, &ntcp_i) {
        let mut options: Options<'_> = Options::new();
        options.insert("host", host);
        options.insert("i", i);
        options.insert("port", port);
        options.insert("s", &s_b64);
        options.insert("v", "2");
        addresses.push(BuildAddress {
            cost: 3,
            expires: Timestamp::from_millis(0),
            transport: "NTCP2",
            options,
        });
    } else if let Some(caps) = ntcp_stub_caps {
        // Matches i2pd's non-published NTCP2 address: caps/static key/version
        // only, no host/port or IV. Peers can verify outbound NTCP2 handshakes
        // without this router claiming a reachable endpoint.
        let mut options: Options<'_> = Options::new();
        options.insert("caps", caps);
        options.insert("s", &s_b64);
        options.insert("v", "2");
        addresses.push(BuildAddress {
            cost: 14,
            expires: Timestamp::from_millis(0),
            transport: "NTCP2",
            options,
        });
    }
    if let (Some(host), Some(port), Some(i)) = (&ntcp_mesh_host_s, &ntcp_port_s, &ntcp_i) {
        let mut options: Options<'_> = Options::new();
        options.insert("host", host);
        options.insert("i", i);
        options.insert("port", port);
        options.insert("s", &s_b64);
        options.insert("v", "2");
        addresses.push(BuildAddress {
            cost: 3,
            expires: Timestamp::from_millis(0),
            transport: "NTCP2",
            options,
        });
    }
    if let (Some(host), Some(port), Some(i)) = (&ssu2_host_s, &ssu2_port_s, &ssu2_i) {
        let mut options: Options<'_> = Options::new();
        options.insert("caps", "BC");
        options.insert("host", host);
        options.insert("i", i);
        options.insert("port", port);
        options.insert("s", &s_b64);
        options.insert("v", "2");
        if let Some(mtu) = &ssu2_mtu_s {
            options.insert("mtu", mtu);
        }
        addresses.push(BuildAddress {
            cost: 3,
            expires: Timestamp::from_millis(0),
            transport: "SSU2",
            options,
        });
    } else if let (Some(caps), Some(i)) = (ssu2_stub_caps, &ssu2_i) {
        // Non-published SSU2 address: caps/static key/intro key/version only.
        // The intro key is required to establish outbound SSU2 sessions behind
        // NAT while still advertising no direct endpoint.
        let mut options: Options<'_> = Options::new();
        options.insert("caps", caps);
        options.insert("i", i);
        options.insert("s", &s_b64);
        options.insert("v", "2");
        addresses.push(BuildAddress {
            cost: 15,
            expires: Timestamp::from_millis(0),
            transport: "SSU2",
            options,
        });
    }
    let published = info.published();
    let timestamp = if now > published {
        now
    } else {
        Timestamp::from_millis(published.millis().saturating_add(1))
    };
    let mut properties: Options<'_> = Options::new();
    properties.insert("router.version", "0.9.71");
    match router.update(&addresses, &properties, timestamp) {
        Ok(_) => {}
        Err(RouterError::InvalidRecord) => return Err(LiveError::Address),
        Err(error) => return Err(error.into()),
    }
    Ok(router.descriptor()?.to_vec())
}

/// Ensures the router descriptor advertises an NTCP2 address with its static
/// X25519 key and a persistent IV. The timestamp may move 1 ms forward when
/// updating an already-fresh record; `Router::update` persists atomically.
pub fn ensure_ntcp2_address(
    router: &mut Router,
    host: IpAddr,
    port: u16,
    now: Timestamp,
) -> Result<Vec<u8>, LiveError> {
    if port == 0 {
        return Err(LiveError::Address);
    }
    let descriptor = router.descriptor()?.to_vec();
    let info = RouterInfo::parse(&descriptor)?;
    let static_key = *router.encryption_key().public_key().as_bytes();
    let s_b64 = encode_b64(&static_key)?;
    let host_text = host.to_string();
    let port_text = port.to_string();
    let check_reserved = router.check_reserved();
    let existing_iv = info.addresses().iter().find_map(|address| {
        if address.transport != ghosts_i2p_protocol::router_info::Transport::Ntcp2 {
            return None;
        }
        if address.options.get("host").copied() != Some(host_text.as_str())
            || address.options.get("port").copied() != Some(port_text.as_str())
            || address.options.get("s").copied() != Some(s_b64.as_str())
            || address
                .check_with_reserved_policy(now, check_reserved)
                .is_err()
        {
            return None;
        }
        address.options.get("i").map(|value| (*value).to_owned())
    });
    let i_b64 = match existing_iv {
        Some(iv) => iv,
        None => {
            let iv: [u8; 16] =
                ghosts_i2p_crypto::modern::rng::random_array().map_err(|_| LiveError::Address)?;
            encode_b64(&iv)?
        }
    };
    let mut address_options: Options<'_> = Options::new();
    address_options.insert("host", &host_text);
    address_options.insert("i", &i_b64);
    address_options.insert("port", &port_text);
    address_options.insert("s", &s_b64);
    address_options.insert("v", "2");
    let build = BuildAddress {
        cost: 3,
        expires: Timestamp::from_millis(0),
        transport: "NTCP2",
        options: address_options,
    };
    let published = info.published();
    let timestamp = if now > published {
        now
    } else {
        Timestamp::from_millis(published.millis().saturating_add(1))
    };
    let mut properties: Options<'_> = Options::new();
    properties.insert("router.version", "0.9.71");
    match router.update(&[build], &properties, timestamp) {
        Ok(_) => {}
        Err(RouterError::InvalidRecord) => return Err(LiveError::Address),
        Err(error) => return Err(error.into()),
    }
    Ok(router.descriptor()?.to_vec())
}

fn select_closest_floodfills(
    target: Hash32,
    candidates: impl IntoIterator<Item = (RouterHash, bool)>,
) -> Vec<RouterHash> {
    let target = target.as_bytes();
    let mut floodfills: Vec<(RouterHash, [u8; 32])> = candidates
        .into_iter()
        .filter(|(_, is_floodfill)| *is_floodfill)
        .map(|(peer, _)| {
            let mut distance = [0u8; 32];
            for (byte, (peer_byte, target_byte)) in distance
                .iter_mut()
                .zip(peer.as_bytes().iter().zip(target.iter()))
            {
                *byte = peer_byte ^ target_byte;
            }
            (peer, distance)
        })
        .collect();
    floodfills.sort_by_key(|(_, distance)| *distance);
    floodfills.into_iter().map(|(peer, _)| peer).collect()
}

fn should_replace_ntcp2_connection(
    local: RouterHash,
    peer: RouterHash,
    existing_outbound: bool,
    new_outbound: bool,
) -> bool {
    if existing_outbound == new_outbound {
        return false;
    }
    let prefer_outbound = local.as_bytes() < peer.as_bytes();
    if new_outbound {
        prefer_outbound
    } else {
        !prefer_outbound
    }
}

struct Connection {
    id: usize,
    outbound: bool,
    stream: TcpStream,
    state: State,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
    write_offset: usize,
    created: Instant,
    last_activity: Instant,
    peer: Option<RouterHash>,
    handle: Option<Handle>,
    padding: usize,
}

enum State {
    Connecting {
        remote_record: Vec<u8>,
        remote_id: RouterHash,
        handle: Handle,
    },
    InitiatorWaitCreated {
        initiator: Initiator,
        handle: Handle,
        remote_id: RouterHash,
    },
    ResponderWaitRequest,
    ResponderWaitConfirmation {
        responder: Responder,
    },
    Data {
        session: Session,
    },
    Closed,
}

struct PendingOutbound {
    peer: RouterHash,
    kind: Kind,
    id: MessageId,
    expires: Timestamp,
    payload: Vec<u8>,
}

fn inherited_observed(
    established: &mut Vec<(RouterHash, IpAddr)>,
    peer: RouterHash,
    connection: &Connection,
) {
    let observed = connection
        .stream
        .peer_addr()
        .map(|address| address.ip())
        .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    established.push((peer, observed));
}

fn load_local_destinations(
    engine: &RouterEngine,
) -> Result<BTreeMap<Hash32, LocalDestination>, LiveError> {
    let Some(bytes) =
        engine.load_private_record(DESTINATIONS_RECORD, DESTINATIONS_KIND, DESTINATIONS_MAX_LEN)?
    else {
        return Ok(BTreeMap::new());
    };
    let bytes = Zeroizing::new(bytes);
    let mut cursor = ByteCursor::new(&bytes);
    let count = usize::from(cursor.read_u16_be().map_err(|_| LiveError::Config)?);
    if count > MAX_DESTINATIONS {
        return Err(LiveError::Config);
    }
    let mut map = BTreeMap::new();
    for _ in 0..count {
        let entry = cursor
            .read_bytes(DESTINATION_ENTRY_LEN)
            .map_err(|_| LiveError::Config)?;
        let keys =
            PrivateKeys::from_bytes(KeyRole::Destination, &entry[..PrivateKeys::SERIALIZED_LEN])
                .map_err(|_| LiveError::Config)?;
        let secret: [u8; 32] = entry[PrivateKeys::SERIALIZED_LEN..]
            .try_into()
            .map_err(|_| LiveError::Config)?;
        let encryption = X25519Private::from_bytes(&secret);
        let hash = Hash32::from_bytes(*keys.identity().ident_hash().as_bytes());
        let listener = Listener::new(X25519Private::from_bytes(&encryption.to_bytes()));
        if map
            .insert(
                hash,
                LocalDestination {
                    keys,
                    encryption,
                    listener,
                    sessions: Table::default(),
                    nickname: None,
                    transient: false,
                },
            )
            .is_some()
        {
            return Err(LiveError::Config);
        }
    }
    cursor.finish().map_err(|_| LiveError::Config)?;
    Ok(map)
}

struct NatPmpRuntime {
    client: NatPmpClient,
    transport: Box<dyn NatPmpTransport>,
    last: Instant,
    last_discover: Instant,
}

struct NatAddressEntry {
    cost: u8,
    expires: Timestamp,
    transport: String,
    options: Vec<(String, String)>,
}

struct UpnpRuntime {
    manager: UpnpManager,
    transport: Box<dyn UpnpTransport>,
    last: Instant,
}

struct NtpRuntime {
    supervisor: NtpSupervisor,
    socket: mio::net::UdpSocket,
    last_tick: Instant,
}

struct NtpSocket<'a>(&'a mut mio::net::UdpSocket);
impl NtpDatagram for NtpSocket<'_> {
    fn send(&mut self, to: SocketAddr, body: &[u8; 48]) -> io::Result<usize> {
        self.0.send_to(body, to)
    }
    fn receive(&mut self, body: &mut [u8; 49]) -> io::Result<(usize, SocketAddr)> {
        self.0.recv_from(body)
    }
}

struct LocalDestination {
    keys: PrivateKeys,
    encryption: X25519Private,
    listener: Listener,
    sessions: Table,
    nickname: Option<String>,
    transient: bool,
}

fn latency_fits(min_ms: u32, max_ms: u32, latency_ms: u32) -> bool {
    (min_ms == 0 || latency_ms >= min_ms) && (max_ms == 0 || latency_ms <= max_ms)
}

fn sample_variance_hops(
    base: usize,
    variance: i8,
    explicit_peers: usize,
) -> Result<usize, LiveError> {
    let span = i16::from(variance).abs();
    let base = i16::try_from(base).map_err(|_| LiveError::Config)?;
    let mut lower = usize::try_from((base - span).max(1)).map_err(|_| LiveError::Config)?;
    let mut upper = usize::try_from((base + span).min(8)).map_err(|_| LiveError::Config)?;
    if explicit_peers > 0 {
        lower = lower.min(explicit_peers).max(1);
        upper = upper.min(explicit_peers).max(lower);
    }
    let width = upper.saturating_sub(lower) + 1;
    let offset = usize::from(
        ghosts_i2p_crypto::modern::rng::random_array::<1>().map_err(|_| LiveError::Entropy)?[0],
    ) % width;
    Ok(lower + offset)
}

/// Isolated tunnel pool and idle policy for one local destination/service.
struct DestinationTunnelPool {
    options: DestinationOptions,
    outbound: Pool,
    inbound_pending: BTreeMap<MessageId, InboundPending>,
    inbound_ready: BTreeMap<TunnelId, InboundEstablished>,
    inbound_next_attempt: Instant,
    inbound_lease_cursor: usize,
    idle: bool,
    last_activity: Instant,
    close_idle: Option<Duration>,
    new_dest_on_resume: bool,
}

impl DestinationTunnelPool {
    fn new(router: RouterHash, options: DestinationOptions) -> Result<Self, LiveError> {
        let outbound = Pool::new_configured(
            router,
            usize::from(options.outbound.quantity),
            usize::from(options.outbound.length),
            options.outbound.variance,
            options.min_latency_ms,
            options.max_latency_ms,
        )?;
        Ok(Self {
            options,
            outbound,
            inbound_pending: BTreeMap::new(),
            inbound_ready: BTreeMap::new(),
            inbound_next_attempt: Instant::now(),
            inbound_lease_cursor: 0,
            idle: false,
            last_activity: Instant::now(),
            close_idle: None,
            new_dest_on_resume: false,
        })
    }

    fn reconfigure(&mut self, options: DestinationOptions) -> Result<(), LiveError> {
        self.outbound.reconfigure(
            usize::from(options.outbound.quantity),
            usize::from(options.outbound.length),
            options.outbound.variance,
            options.min_latency_ms,
            options.max_latency_ms,
        )?;
        self.options = options;
        Ok(())
    }

    fn inbound_policy(&self) -> PathPolicy {
        PathPolicy {
            explicit_peers: self.options.explicit_peers.clone(),
            trusted_routers: self.options.trusted_routers.clone(),
            ordering_key: self.options.inbound_random_key,
        }
    }

    fn outbound_policy(&self) -> PathPolicy {
        PathPolicy {
            explicit_peers: self.options.explicit_peers.clone(),
            trusted_routers: self.options.trusted_routers.clone(),
            ordering_key: self.options.outbound_random_key,
        }
    }

    fn inbound_latency_fits(&self, tunnel: &InboundEstablished) -> bool {
        latency_fits(
            self.options.min_latency_ms,
            self.options.max_latency_ms,
            tunnel.latency_ms(),
        )
    }

    fn inbound_leases(&self) -> impl Iterator<Item = &InboundEstablished> {
        self.inbound_ready
            .values()
            .filter(|tunnel| self.inbound_latency_fits(tunnel))
    }

    fn has_usable_inbound(&self) -> bool {
        self.inbound_leases().next().is_some()
    }

    fn first_inbound_lease(&self) -> Option<(RouterHash, TunnelId)> {
        self.inbound_leases()
            .next()
            .map(|tunnel| (tunnel.gateway().router, tunnel.gateway().tunnel))
    }

    fn next_inbound_lease(&mut self) -> Option<(RouterHash, TunnelId)> {
        let leases: Vec<(RouterHash, TunnelId)> = self
            .inbound_leases()
            .map(|tunnel| (tunnel.gateway().router, tunnel.gateway().tunnel))
            .collect();
        if leases.is_empty() {
            return None;
        }
        let index = self.inbound_lease_cursor % leases.len();
        self.inbound_lease_cursor = self.inbound_lease_cursor.wrapping_add(1);
        Some(leases[index])
    }
}

/// Bounded live state for one established destination ratchet generation.
#[derive(Clone, Default)]
struct DestinationSessionRuntime {
    last_activity: Option<Instant>,
    last_ack_request: Option<Instant>,
    last_rotation_attempt: Option<Instant>,
    rotation_pending: bool,
    forward_sent: u64,
    reverse_sent: u64,
    rotations_completed: u64,
    ack_requests_sent: u64,
    acks_confirmed: u64,
    acks_sent: u64,
    statuses_requested: u64,
    statuses_confirmed: u64,
    statuses_sent: u64,
    receipts_timed_out: u64,
    forwarded_cloves: u64,
}

/// Public redacted snapshot of one established destination session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DestinationSessionStatus {
    pub session_id: u64,
    pub rotation_pending: bool,
    pub forward_sent: u64,
    pub reverse_sent: u64,
    pub rotations_completed: u64,
    pub ack_requests_sent: u64,
    pub acks_confirmed: u64,
    pub acks_sent: u64,
    pub statuses_requested: u64,
    pub statuses_confirmed: u64,
    pub statuses_sent: u64,
    pub receipts_timed_out: u64,
    pub forwarded_cloves: u64,
    pub send_tagset: u16,
    pub send_index: u16,
}

struct PendingDestinationHandshake {
    remote: Hash32,
    waiting: Waiting,
    kind: Kind,
    id: MessageId,
    expires: Timestamp,
    payload: Vec<u8>,
    started: Instant,
    attempts: u32,
    next_retry: Option<Instant>,
}

struct PendingDestinationReply {
    flight: ReplyFlight,
    deadline: Instant,
    attempts: u32,
    next_retry: Option<Instant>,
}

struct OwnedGarlicClove {
    delivery: GarlicDelivery,
    kind: Kind,
    id: MessageId,
    expires: Timestamp,
    payload: Vec<u8>,
}

struct LiveStream {
    destination: Hash32,
    remote: Hash32,
    incoming: bool,
    connection: StreamConnection,
    inbound: Vec<u8>,
    pending_write: Vec<u8>,
    sent_bytes: u64,
    received_bytes: u64,
    outbound_limit: u32,
    inbound_limit: u32,
    outbound_budget: u64,
    inbound_budget: u64,
    outbound_updated: Instant,
    inbound_updated: Instant,
    last_activity: Instant,
    last_send: Instant,
}

fn refill_stream_budget(budget: u64, elapsed: Duration, limit: u32) -> u64 {
    let capacity = u64::from(limit);
    let added = elapsed.as_nanos().saturating_mul(u128::from(limit)) / 1_000_000_000;
    capacity.min(budget.saturating_add(u64::try_from(added).unwrap_or(u64::MAX)))
}

fn new_stream_connection(id: u32, options: Option<&DestinationOptions>) -> StreamConnection {
    match options {
        Some(options) => StreamConnection::new_with_policy(
            id,
            u32::from(options.max_window),
            options.profile == 2,
            options.max_resends,
        ),
        None => StreamConnection::new(id),
    }
}

#[derive(Clone)]
struct RemoteLeaseInfo {
    key: [u8; 32],
    leases: Vec<(RouterHash, TunnelId, Timestamp)>,
    identity: Vec<u8>,
}

impl RemoteLeaseInfo {
    fn usable_leases(&self, wall: Timestamp) -> Vec<(RouterHash, TunnelId)> {
        self.leases
            .iter()
            .filter(|(_, _, expires)| *expires > wall)
            .map(|(gateway, tunnel, _)| (*gateway, *tunnel))
            .collect()
    }

    fn first_usable_lease(&self, wall: Timestamp) -> Option<(RouterHash, TunnelId)> {
        self.leases
            .iter()
            .find(|(_, _, expires)| *expires > wall)
            .map(|(gateway, tunnel, _)| (*gateway, *tunnel))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationReceived {
    pub destination: Hash32,
    pub remote: Hash32,
    pub kind: Kind,
    pub id: MessageId,
    pub payload: Vec<u8>,
}

struct EncryptedLeaseSetLookup {
    blinded: BlindedPublicKey,
    secret: Option<ClientSecret>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DiscoveredRouter {
    router: RouterHash,
    source: Option<RouterHash>,
}

struct LookupJob {
    ticket: Ticket,
    current_attempt: Option<Attempt>,
    encrypted: Option<OneWayAttempt>,
    lease_set: bool,
    tunneled: bool,
    exploratory: bool,
    background: bool,
    local_destination: Option<Hash32>,
    encrypted_lease_set: Option<EncryptedLeaseSetLookup>,
}

struct ControlConn {
    stream: UnixStream,
    read_buf: Vec<u8>,
    write_buf: Vec<u8>,
    write_offset: usize,
    close_after_write: bool,
    created: Instant,
}

struct ServiceListener {
    listener: TcpListener,
    local_destination: Hash32,
}

struct TcpForwardListener {
    listener: Option<TcpListener>,
    local_destination: Hash32,
    target: TcpForwardTarget,
}

#[derive(Clone, Copy)]
enum TcpForwardTarget {
    Destination { hash: Hash32 },
    Local(SocketAddr),
    BobInbound,
    BobServer { target: SocketAddr, quiet: bool },
}

struct BobLiveDestination {
    hash: Hash32,
    in_host: String,
    in_port: u16,
    out_host: String,
    out_port: u16,
    quiet: bool,
    active: bool,
    tunnel_type: TunnelType,
    forward_ids: Vec<u16>,
    proxy_id: Option<u16>,
}

struct BobProxyRuntime {
    listener: TcpListener,
    local_destination: Hash32,
    kind: client::ServiceKind,
    nickname: String,
}

struct UdpForwardListener {
    socket: mio::net::UdpSocket,
    local_destination: Hash32,
    local_addr: SocketAddr,
    name: String,
    target: Hash32,
    target_port: u16,
}

#[derive(Debug, Clone)]
struct StoppedService {
    kind: String,
    name: String,
    listen: SocketAddr,
    local_destination: Hash32,
    destination: Option<Hash32>,
    target_port: u16,
    local_target: Option<SocketAddr>,
    acl: String,
    max_connections: usize,
    allowed_peers: Vec<DestinationHash>,
}

fn acl_summary(allowed_peers: &[DestinationHash]) -> String {
    if allowed_peers.is_empty() {
        "open".to_owned()
    } else {
        format!("allowlist:{}", allowed_peers.len())
    }
}

fn acl_peer_strings(allowed_peers: &[DestinationHash]) -> Vec<String> {
    allowed_peers
        .iter()
        .filter_map(|peer| encode_b64(peer.as_bytes()).ok())
        .collect()
}

fn decode_allowed_peers(peers: &[String]) -> Result<Vec<DestinationHash>, String> {
    if peers.len() > 64 {
        return Err("too many allowed peers".to_owned());
    }
    let mut out = Vec::with_capacity(peers.len());
    for text in peers {
        if text.len() != 44 {
            return Err("invalid allowed peer".to_owned());
        }
        let mut bytes = [0u8; 32];
        let size = base64_decode(
            text.as_bytes(),
            &mut bytes,
            Limits {
                input: 44,
                output: 32,
            },
        )
        .map_err(|_| "invalid allowed peer".to_owned())?;
        if size != 32 || bytes.iter().all(|byte| *byte == 0) {
            return Err("invalid allowed peer".to_owned());
        }
        let hash = DestinationHash::from_bytes(bytes);
        if out.contains(&hash) {
            return Err("duplicate allowed peer".to_owned());
        }
        out.push(hash);
    }
    Ok(out)
}

struct SamUdpListener {
    socket: mio::net::UdpSocket,
    local_destination: Hash32,
}

struct SubscriptionJob {
    host: String,
    port: u16,
    path: String,
    local_destination: Hash32,
    target: Hash32,
    stream_id: Option<u32>,
    request_sent: bool,
    buffer: Vec<u8>,
    deadline: Instant,
}

fn subscription_response_body(input: &[u8], closed: bool) -> Result<Option<Vec<u8>>, LiveError> {
    let Some((response, header_len)) =
        Response::parse(input, &HttpLimits::default()).map_err(|_| LiveError::Config)?
    else {
        return Ok(None);
    };
    if response.code == 304 {
        return Ok(Some(Vec::new()));
    }
    if response.code != 200 {
        return Err(LiveError::Config);
    }
    let body = &input[header_len..];
    let raw = match response.framing().map_err(|_| LiveError::Config)? {
        BodyFraming::Length(length) => {
            let length = usize::try_from(length).map_err(|_| LiveError::Oversized)?;
            if length > MAX_SUBSCRIPTION_BYTES {
                return Err(LiveError::Oversized);
            }
            if body.len() < length {
                return Ok(None);
            }
            body[..length].to_vec()
        }
        BodyFraming::Chunked => match merge_chunked(body, &HttpLimits::default()) {
            Ok(body) => body,
            Err(HttpError::Incomplete) => return Ok(None),
            Err(_) => return Err(LiveError::Config),
        },
        BodyFraming::None => {
            if !closed {
                return Ok(None);
            }
            body.to_vec()
        }
    };
    if raw.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(LiveError::Oversized);
    }
    let body = if response.is_gzipped(true) {
        gunzip(&raw, MAX_SUBSCRIPTION_BYTES).map_err(|_| LiveError::Config)?
    } else {
        raw
    };
    if body.len() > MAX_SUBSCRIPTION_BYTES {
        return Err(LiveError::Oversized);
    }
    Ok(Some(body))
}

pub struct LiveNode {
    engine: RouterEngine,
    router_receiver: RouterReceiver,
    lookup_replies: OneWayLookupRegistry,
    build_replies: BTreeMap<[u8; 8], PendingReply>,
    clock: SystemClock,
    poll: Poll,
    events: Events,
    listener: Option<TcpListener>,
    listen_addr: SocketAddr,
    control_listener: Option<UnixListener>,
    control: Option<Control>,
    control_conns: BTreeMap<usize, ControlConn>,
    next_control_id: usize,
    control_tls_listener: Option<mio::net::TcpListener>,
    control_tls_config: Option<std::sync::Arc<rustls::ServerConfig>>,
    control_tls_conns: BTreeMap<usize, control_tls::TlsControlConn>,
    next_tls_control_id: usize,
    web_console: Option<web::WebConsole>,
    web_conns: BTreeMap<usize, web::WebConn>,
    next_web_id: usize,
    torrent_servers: Vec<torrent::TorrentServer>,
    torrent_conns: BTreeMap<usize, torrent::TorrentConn>,
    next_torrent_conn_id: usize,
    torrent_tunnels: Vec<torrent::TorrentTunnelInfo>,
    torrent_tracker_tasks: Vec<torrent::TrackerTask>,
    torrent_peer_tasks: Vec<torrent::PeerTask>,
    torrent_inbound_tasks: Vec<torrent::InboundPeerTask>,
    torrent_magnet_tasks: Vec<torrent::MagnetPeerTask>,
    torrent_datagrams: Vec<torrent::TorrentDatagram>,
    next_torrent_tracker_tx: u32,
    torrent_dht: BTreeMap<usize, torrent::DhtRuntime>,
    connections: BTreeMap<usize, Connection>,
    by_peer: BTreeMap<RouterHash, usize>,
    next_connection_id: usize,
    settings: LiveSettings,
    online: bool,
    local_record: Vec<u8>,
    replay: ReplayCache,
    received: Vec<ReceivedMessage>,
    pending_outbound: Vec<PendingOutbound>,
    deferred_outbound: Vec<(Instant, PendingOutbound)>,
    lookups: BTreeMap<Hash32, LookupJob>,
    lookup_results: Vec<(RouterHash, bool)>,
    local_destinations: BTreeMap<Hash32, LocalDestination>,
    remote_destinations: BTreeMap<Hash32, RemoteLeaseInfo>,
    blinded_destinations: BTreeMap<[u8; 32], Hash32>,
    remote_lease_cursor: BTreeMap<Hash32, usize>,
    family_certs: FamilyCertificates,
    trusted_families: BTreeSet<String>,
    family_members: BTreeMap<RouterHash, String>,
    floodfill: FloodfillState,
    inbound_lease_cursor: usize,
    last_leaseset_publish: Option<Instant>,
    leaseset_published: BTreeMap<Hash32, Timestamp>,
    leaseset_withdrawn: BTreeSet<Hash32>,
    destination_pending: BTreeMap<Hash32, Vec<PendingDestinationHandshake>>,
    destination_replies: BTreeMap<(Hash32, Hash32), PendingDestinationReply>,
    destination_handshake_payloads: BTreeMap<(Hash32, Hash32, u8, MessageId), Instant>,
    destination_sessions: BTreeMap<(Hash32, Hash32), SessionId>,
    destination_session_runtime: BTreeMap<(Hash32, Hash32), DestinationSessionRuntime>,
    destination_received: Vec<DestinationReceived>,
    next_session: u64,
    streams: BTreeMap<u32, LiveStream>,
    stream_index: BTreeMap<(Hash32, Hash32, u32), u32>,
    stream_accepted: Vec<u32>,
    stream_pongs: Vec<(Hash32, Hash32, u32)>,
    stream_admissions: BTreeMap<Hash32, Vec<Instant>>,
    outbound_pool: Option<Pool>,
    inbound_pending: BTreeMap<MessageId, InboundPending>,
    inbound_ready: BTreeMap<TunnelId, InboundEstablished>,
    inbound_next_attempt: Instant,
    destination_pools: BTreeMap<Hash32, DestinationTunnelPool>,
    publication: Publication,
    publish_pending: Option<(RouterHash, MessageId, Instant)>,
    publish_results: Vec<(RouterHash, bool)>,
    last_dial: Instant,
    nat_pmp: Option<NatPmpRuntime>,
    upnp: Option<UpnpRuntime>,
    transit: Option<Registry>,
    endpoint_reassembly: Endpoint,
    last_refresh: Instant,
    last_router_info_publish: Instant,
    discovery_queue: VecDeque<DiscoveredRouter>,
    discovered_queued: BTreeSet<RouterHash>,
    last_exploration: Instant,
    last_discovery: Instant,
    dial_cursor: usize,
    floodfill_count_cache: Option<(Instant, usize)>,
    tunnel_peer_cache: Option<(Instant, usize, Vec<PoolPeer>)>,
    last_netdb_status_refresh: Instant,
    last_cache_save: Instant,
    last_summary_log: Instant,
    started: Instant,
    config: RouterConfig,
    config_path: Option<std::path::PathBuf>,
    address_book: AddressBook,
    addressbook_subscription_urls: Vec<String>,
    addressbook_subscription_index: usize,
    addressbook_subscription: Option<SubscriptionJob>,
    addressbook_subscription_next_attempt: Instant,
    socks_listener: Option<ServiceListener>,
    http_listener: Option<ServiceListener>,
    sam_listener: Option<ServiceListener>,
    i2cp_listener: Option<ServiceListener>,
    bob_listener: Option<TcpListener>,
    bob_destinations: BTreeMap<String, BobLiveDestination>,
    bob_proxy_listeners: BTreeMap<u16, BobProxyRuntime>,
    next_bob_proxy: u16,
    tcp_forwarder: TcpForwarder,
    tcp_forwards: BTreeMap<u16, TcpForwardListener>,
    stopped_services: BTreeMap<(String, String), StoppedService>,
    udp_forwarder: UdpForwarder,
    udp_listeners: BTreeMap<u16, UdpForwardListener>,
    sam_udp: Option<SamUdpListener>,
    sam_sessions: BTreeMap<String, client::SamSessionState>,
    client_conns: BTreeMap<usize, client::ClientConn>,
    next_client_id: usize,
    socks_outproxy: Option<SocketAddr>,
    stream_policies: BTreeMap<Hash32, DestinationOptions>,
    ntp: Option<NtpRuntime>,
    ntp_offset_ms: i64,
    wall_floor_ms: AtomicU64,
    peer_time: Option<TimeAdjuster>,
    ssu2: Option<ssu2::Ssu2Runtime>,
    geoip: Option<Arc<crate::geoip::GeoIpDb>>,
    geoip_view: GeoIpView,
    shutdown_requested: bool,
    restart_requested: bool,
}

impl LiveNode {
    pub fn new(
        mut router: Router,
        config: &RouterConfig,
        settings: LiveSettings,
        control: Option<Control>,
    ) -> Result<Self, LiveError> {
        let inbound_hops = if settings.inbound_hops == 0 {
            settings.tunnel_hops
        } else {
            settings.inbound_hops
        };
        let family_name = if config.family.is_empty() {
            None
        } else {
            Some(family_names::normalize_name(&config.family).map_err(|_| LiveError::Config)?)
        };
        let trusted_family_names =
            family_names::parse_list(&config.trust_family).map_err(|_| LiveError::Config)?;
        if config.network_id == 0
            || settings.max_connections == 0
            || settings.max_connections > 1024
            || settings.padding > MAX_PADDING
            || settings.handshake_timeout.is_zero()
            || settings.idle_timeout.is_zero()
            || settings.destination_handshake_timeout.is_zero()
            || (settings.tunnel_quantity == 0
                && settings.inbound_quantity == 0
                && settings.tunnel_hops != 0)
            || (settings.tunnel_quantity > 16 || settings.inbound_quantity > 16)
            || (settings.tunnel_quantity > 0 && !(1..=8).contains(&settings.tunnel_hops))
            || (settings.inbound_quantity > 0 && !(1..=8).contains(&inbound_hops))
            || (settings.ssu2_advertised.is_some() && settings.ssu2_listen.is_none())
            || (settings
                .ssu2_mtu4
                .is_some_and(|mtu| !(1280..=1500).contains(&mtu)))
            || (settings
                .ssu2_mtu6
                .is_some_and(|mtu| !(1280..=1500).contains(&mtu)))
            || (config.trust_enabled
                && config.trust_routers.is_empty()
                && trusted_family_names.is_empty())
            || (config.trust_hidden && !config.trust_enabled)
            || config.trust_routers.len() > 64
        {
            return Err(LiveError::Config);
        }
        let certs_root = settings
            .certs_dir
            .clone()
            .or_else(|| config.certs_dir.clone())
            .unwrap_or_else(|| router.data_dir().root().join("certificates"));
        let family_certs = FamilyCertificates::load_directory(&certs_root)?;
        for name in &trusted_family_names {
            if !family_certs.contains(name) {
                return Err(LiveError::Family(FamilyError::Certificate));
            }
        }
        let config_state = config.clone();
        let addressbook_subscription_urls = if config.addressbook_enabled {
            let mut urls = Vec::new();
            if let Some(url) = &config.addressbook_default_url {
                urls.push(url.clone());
            }
            for url in &config.addressbook_subscriptions {
                if !urls.contains(url) && urls.len() < 16 {
                    urls.push(url.clone());
                }
            }
            urls
        } else {
            Vec::new()
        };
        let config_path = settings.config_path.clone();
        let clock = SystemClock::default();
        let wall = clock.wall().map_err(|_| LiveError::Config)?;
        let mono = clock.monotonic().map_err(|_| LiveError::Config)?;
        let mut listener = if settings.ntcp_enabled {
            Some(TcpListener::bind(settings.listen)?)
        } else {
            None
        };
        let listen_addr = match listener.as_ref() {
            Some(listener) => listener.local_addr()?,
            None => settings.listen,
        };
        let mut ssu2_socket = match settings.ssu2_listen {
            Some(address) => Some(mio::net::UdpSocket::bind(address)?),
            None => None,
        };
        let ssu2_listen_addr = match ssu2_socket.as_ref() {
            Some(socket) => Some(socket.local_addr()?),
            None => None,
        };
        let static_key = *router.encryption_key().public_key().as_bytes();
        let ntcp_published = settings.ntcp_enabled && settings.ntcp_published;
        let ssu2_enabled = ssu2_listen_addr.is_some();
        let ssu2_published = ssu2_enabled && settings.ssu2_published;
        let mesh_ntcp = if config.meshnets_yggdrasil {
            config.meshnets_yggaddress.or_else(local_yggdrasil_address)
        } else {
            None
        };
        let mesh_extra = if settings
            .advertised
            .is_some_and(|advertised| ghosts_i2p_core::config::is_yggdrasil_ip(advertised.ip()))
        {
            None
        } else {
            mesh_ntcp
        };
        if ssu2_enabled
            || !ntcp_published
            || mesh_ntcp.is_some()
            || (ntcp_published && settings.advertised.is_none())
        {
            let descriptor = router.descriptor()?.to_vec();
            let info = RouterInfo::parse(&descriptor)?;
            let unpublished_for_nat = settings.advertised.is_none()
                && settings.ssu2_advertised.is_none()
                && info.capabilities().is_some_and(|caps| caps.contains('U'))
                && info
                    .addresses()
                    .iter()
                    .all(|address| !address.options.contains_key("host"));
            let s_b64 = encode_b64(&static_key)?;
            let ntcp_endpoint = if ntcp_published {
                if let Some(advertised) = settings.advertised {
                    Some((
                        advertised.ip(),
                        if advertised.port() == 0 {
                            listen_addr.port()
                        } else {
                            advertised.port()
                        },
                    ))
                } else if let Some((host, port, _)) =
                    existing_live_address(&info, false, &s_b64, wall, config.reservedrange)
                {
                    Some((
                        host.parse::<IpAddr>().map_err(|_| LiveError::Address)?,
                        port.parse::<u16>().map_err(|_| LiveError::Address)?,
                    ))
                } else if let Some(mesh) = mesh_ntcp {
                    Some((IpAddr::V6(mesh), listen_addr.port()))
                } else if unpublished_for_nat {
                    None
                } else {
                    return Err(LiveError::MissingAddress);
                }
            } else {
                None
            };
            let ssu2_endpoint = if let Some(ssu2_bound) = ssu2_listen_addr
                && ssu2_published
            {
                if let Some(advertised) = settings.ssu2_advertised {
                    let mtu = if advertised.ip().is_ipv6() {
                        settings.ssu2_mtu6.unwrap_or(0)
                    } else {
                        settings.ssu2_mtu4.unwrap_or(0)
                    };
                    Some((
                        advertised.ip(),
                        if advertised.port() == 0 {
                            ssu2_bound.port()
                        } else {
                            advertised.port()
                        },
                        mtu,
                    ))
                } else if let Some((host, port, _)) =
                    existing_live_address(&info, true, &s_b64, wall, config.reservedrange)
                {
                    let ip = host.parse::<IpAddr>().map_err(|_| LiveError::Address)?;
                    let mtu = if ip.is_ipv6() {
                        settings.ssu2_mtu6.unwrap_or(0)
                    } else {
                        settings.ssu2_mtu4.unwrap_or(0)
                    };
                    Some((
                        ip,
                        port.parse::<u16>().map_err(|_| LiveError::Address)?,
                        mtu,
                    ))
                } else if unpublished_for_nat {
                    None
                } else {
                    return Err(LiveError::MissingAddress);
                }
            } else {
                None
            };
            let ntcp_stub_caps = (ntcp_published && ntcp_endpoint.is_none())
                .then_some(if listen_addr.is_ipv4() { "4" } else { "6" });
            let ssu2_stub_caps =
                (ssu2_published && ssu2_endpoint.is_none()).then_some(match ssu2_listen_addr {
                    Some(address) if address.is_ipv4() => "4",
                    Some(_) => "6",
                    None => "4",
                });
            if ntcp_endpoint.is_some()
                || ssu2_endpoint.is_some()
                || ntcp_stub_caps.is_some()
                || ssu2_stub_caps.is_some()
                || !info.addresses().is_empty()
            {
                ensure_selected_addresses(
                    &mut router,
                    ntcp_endpoint,
                    ntcp_stub_caps,
                    ssu2_endpoint,
                    ssu2_stub_caps,
                    mesh_extra,
                    wall,
                    config.reservedrange,
                )?;
            }
        } else if let Some(advertised) = settings.advertised {
            let port = if advertised.port() == 0 {
                listen_addr.port()
            } else {
                advertised.port()
            };
            ensure_ntcp2_address(&mut router, advertised.ip(), port, wall)?;
        } else {
            let descriptor = router.descriptor()?.to_vec();
            if !router_has_valid_ntcp2_address(&descriptor, static_key, wall, config.reservedrange)?
            {
                let info = RouterInfo::parse(&descriptor)?;
                let unpublished_empty = info.addresses().is_empty()
                    && info
                        .options()
                        .get("caps")
                        .is_some_and(|caps| caps.contains('U'));
                if !unpublished_empty {
                    return Err(LiveError::MissingAddress);
                }
            }
        }
        let family_signature = if let Some(name) = family_name.as_deref() {
            if !family_certs.contains(name) {
                return Err(LiveError::Family(FamilyError::Certificate));
            }
            let key_path = router
                .data_dir()
                .root()
                .join("family")
                .join(format!("{name}.key"));
            let metadata =
                std::fs::metadata(&key_path).map_err(|_| LiveError::Family(FamilyError::Key))?;
            if metadata.len() > 64 * 1024 {
                return Err(LiveError::Family(FamilyError::Limit));
            }
            let pem = Zeroizing::new(
                std::fs::read(&key_path).map_err(|_| LiveError::Family(FamilyError::Key))?,
            );
            let pem = std::str::from_utf8(&pem).map_err(|_| LiveError::Family(FamilyError::Pem))?;
            let signer = FamilySigner::from_pem(pem)?;
            if !family_certs.public_key_matches(name, &signer.public_key()) {
                return Err(LiveError::Family(FamilyError::Certificate));
            }
            Some(signer.sign_claim(name, &router.identity())?)
        } else {
            None
        };
        router.ensure_family_claim(family_name.as_deref(), family_signature.as_deref(), wall)?;
        router.ensure_caps(wall)?;
        let local_record = router.descriptor()?.to_vec();
        let mut engine = RouterEngine::new(router, config, mono)?;
        let _ = engine.restore_cache(wall)?;
        let mut family_members = BTreeMap::new();
        for (peer, raw) in engine.stored_routers(wall)? {
            let Ok(info) = RouterInfo::parse(&raw) else {
                continue;
            };
            match family_certs.verify_router(&info) {
                Ok(Some(family)) => {
                    family_members.insert(peer, family);
                }
                Ok(None) => {}
                Err(_) => {
                    let _ = engine.remove_router(peer);
                }
            }
        }
        if config_state.persist_profiles {
            engine.restore_profiles(mono)?;
        }
        let address_book = if !config_state.addressbook_enabled {
            AddressBook::new()
        } else if config_state.persist_addressbook {
            match AddressBook::restore(engine.data_dir()) {
                Ok(book) => book,
                Err(ghosts_i2p_client::address_book::Error::Storage(
                    ghosts_i2p_core::storage::StorageError::Io(std::io::ErrorKind::NotFound),
                )) => AddressBook::new(),
                Err(_) => return Err(LiveError::Config),
            }
        } else {
            AddressBook::new()
        };
        let local_destinations = load_local_destinations(&engine)?;
        let local_id = engine.identity();
        let outbound_pool = if settings.tunnel_quantity > 0 {
            Some(Pool::new(
                local_id,
                settings.tunnel_quantity,
                settings.tunnel_hops,
            )?)
        } else {
            None
        };
        let transit =
            if settings.accept_transit && !config_state.notransit && config_state.share > 0 {
                Some(build_transit(local_id, &config_state, mono)?)
            } else {
                None
            };
        let endpoint_reassembly = Endpoint::new(64, 256 * 1024)?;
        let publication = Publication::new(local_id, Duration::from_secs(10))?;
        let (geoip, geoip_view) = match settings.geoip_dir.as_deref() {
            None => match crate::geoip::GeoIpDb::load_bundled() {
                Ok(database) => {
                    let prefixes = database.prefix_count();
                    let countries = database.country_count();
                    (
                        Some(database),
                        GeoIpView {
                            configured: true,
                            loaded: true,
                            prefixes,
                            countries,
                            message: format!(
                                "Bundled offline GeoIP dataset loaded ({})",
                                crate::geoip::BUNDLED_LABEL
                            ),
                        },
                    )
                }
                Err(_) => (
                    None,
                    GeoIpView {
                        configured: true,
                        loaded: false,
                        prefixes: 0,
                        countries: 0,
                        message: "Bundled offline GeoIP dataset unavailable".to_owned(),
                    },
                ),
            },
            Some(path) => match crate::geoip::GeoIpDb::load(path) {
                Ok(database) => {
                    let prefixes = database.prefix_count();
                    let countries = database.country_count();
                    (
                        Some(Arc::new(database)),
                        GeoIpView {
                            configured: true,
                            loaded: true,
                            prefixes,
                            countries,
                            message: "Offline GeoIP dataset loaded".to_owned(),
                        },
                    )
                }
                Err(_) => (
                    None,
                    GeoIpView {
                        configured: true,
                        loaded: false,
                        prefixes: 0,
                        countries: 0,
                        message: "Offline GeoIP dataset unavailable".to_owned(),
                    },
                ),
            },
        };
        let mut control = control;
        if let Some(control) = control.as_mut() {
            control.set_router_info(env!("CARGO_PKG_VERSION"), "live", 0);
            control.set_config_snapshot(config_view(&config_state, config_path.is_some())?);
            control.set_tunnel_config(tunnel_config_view_from_path(
                config_state.tun_conf.as_deref(),
            ));
            control.set_geoip_status(geoip_view.clone());
            control.push_log(wall.seconds(), "info", "router", "live runtime started");
            control.push_log(
                wall.seconds(),
                "info",
                "router",
                format!(
                    "Ghosts-I2P {} network {} router {}",
                    env!("CARGO_PKG_VERSION"),
                    config_state.network_id,
                    hex_bytes(local_id.as_bytes())
                ),
            );
            control.push_log(
                wall.seconds(),
                "info",
                "config",
                match &config_path {
                    Some(path) => format!("using configuration {}", path.display()),
                    None => "using built-in configuration defaults".to_owned(),
                },
            );
            control.push_log(
                wall.seconds(),
                "info",
                "storage",
                format!("router store {}", engine.data_dir().root().display()),
            );
            if settings.ntcp_enabled {
                let advertised = settings.advertised.map(|address| {
                    std::net::SocketAddr::new(
                        address.ip(),
                        if address.port() == 0 {
                            listen_addr.port()
                        } else {
                            address.port()
                        },
                    )
                });
                control.push_log(
                    wall.seconds(),
                    "info",
                    "ntcp2",
                    format!(
                        "listening on {} (published={}, advertised={})",
                        settings.listen,
                        settings.ntcp_published,
                        advertised.map_or_else(|| "none".to_owned(), |address| address.to_string())
                    ),
                );
            }
            if let Some(ssu2) = settings.ssu2_listen {
                let advertised = settings.ssu2_advertised.map(|address| {
                    std::net::SocketAddr::new(
                        address.ip(),
                        if address.port() == 0 {
                            ssu2_listen_addr.map_or(ssu2.port(), |bound| bound.port())
                        } else {
                            address.port()
                        },
                    )
                });
                control.push_log(
                    wall.seconds(),
                    "info",
                    "ssu2",
                    format!(
                        "listening on {ssu2} (published={}, advertised={})",
                        settings.ssu2_published,
                        advertised.map_or_else(|| "none".to_owned(), |address| address.to_string())
                    ),
                );
            }
            if config_state.http_enabled {
                control.push_log(
                    wall.seconds(),
                    "info",
                    "web",
                    format!(
                        "console http://{}:{}",
                        config_state.http_address, config_state.http_port
                    ),
                );
            }
            if config_state.httpproxy_enabled {
                control.push_log(
                    wall.seconds(),
                    "info",
                    "httpproxy",
                    format!(
                        "listening on {}:{}",
                        config_state.httpproxy_address, config_state.httpproxy_port
                    ),
                );
            }
            if config_state.socksproxy_enabled {
                control.push_log(
                    wall.seconds(),
                    "info",
                    "socksproxy",
                    format!(
                        "listening on {}:{}",
                        config_state.socksproxy_address, config_state.socksproxy_port
                    ),
                );
            }
            if config_state.sam_enabled {
                control.push_log(
                    wall.seconds(),
                    "info",
                    "sam",
                    format!(
                        "listening on {}:{}",
                        config_state.sam_address, config_state.sam_port
                    ),
                );
            }
            if config_state.i2cp_enabled {
                control.push_log(
                    wall.seconds(),
                    "info",
                    "i2cp",
                    format!(
                        "listening on {}:{}",
                        config_state.i2cp_address, config_state.i2cp_port
                    ),
                );
            }
            control.push_log(
                wall.seconds(),
                "info",
                "nat",
                format!(
                    "UPnP={} NAT-PMP fallback={} NAT={}",
                    config_state.upnp_enabled, config_state.nat, config_state.nat
                ),
            );
            control.push_log(
                wall.seconds(),
                "info",
                "reseed",
                format!(
                    "bootstrap routers={} threshold={} urls={}",
                    engine.router_count(),
                    config_state.reseed_threshold,
                    config_state.reseed_urls.len()
                ),
            );
            if geoip_view.configured {
                control.push_log(
                    wall.seconds(),
                    if geoip_view.loaded { "info" } else { "warn" },
                    "geoip",
                    geoip_view.message.clone(),
                );
            }
        }
        let poll = Poll::new()?;
        let events = Events::with_capacity(128);
        let web_console = if config_state.http_enabled {
            let address = SocketAddr::new(config_state.http_address, config_state.http_port);
            let mut listener = TcpListener::bind(address)?;
            poll.registry()
                .register(&mut listener, TOKEN_WEB_LISTENER, Interest::READABLE)?;
            let auth_header = config_state.http_auth.then(|| {
                let credentials = format!("{}:{}", config_state.http_user, config_state.http_pass);
                format!("Basic {}", web::standard_base64(credentials.as_bytes()))
            });
            Some(web::WebConsole {
                listener,
                auth_header,
                strict_host: config_state.http_strict_headers,
                hostname: config_state.http_hostname.clone(),
                webroot: config_state.http_webroot.clone(),
            })
        } else {
            None
        };
        if let Some(listener) = listener.as_mut() {
            poll.registry()
                .register(listener, TOKEN_NTCP_LISTENER, Interest::READABLE)?;
        }
        let ssu2_proxy = if ssu2_socket.is_some() {
            match config_state.ssu2_proxy.as_deref() {
                Some(url) => Some(ssu2::parse_ssu2_proxy_endpoint(url)?),
                None => None,
            }
        } else {
            None
        };
        let mut ssu2 = match ssu2_socket.as_mut() {
            Some(socket) => {
                poll.registry()
                    .register(socket, TOKEN_SSU2_UDP, Interest::READABLE)?;
                let listen = ssu2_listen_addr.expect("bound address");
                let max_datagram = if listen.is_ipv6() {
                    settings.ssu2_mtu6
                } else {
                    settings.ssu2_mtu4
                }
                .map_or(1200, usize::from);
                Some(ssu2::Ssu2Runtime::new(
                    ssu2_socket.take().expect("socket"),
                    listen,
                    max_datagram,
                    settings.ssu2_firewalled4,
                    settings.ssu2_firewalled6,
                    ssu2_proxy,
                )?)
            }
            None => None,
        };
        if let Some(runtime) = ssu2.as_mut() {
            runtime.start_proxy(&poll)?;
        }
        let mut ntp = build_ntp_runtime(&config_state)?;
        if let Some(runtime) = ntp.as_mut() {
            poll.registry()
                .register(&mut runtime.socket, TOKEN_NTP_UDP, Interest::READABLE)?;
        }
        let replay = ReplayCache::new(4096)?;
        let peer_time = if config_state.ntp_from_peers {
            Some(
                TimeAdjuster::new(AdjustmentPolicy {
                    max_offset_ms: 60_000,
                    max_rtt: Duration::from_secs(5),
                    freshness: Duration::from_secs(24 * 3600),
                    quorum: 3,
                    capacity: 64,
                    max_spread_ms: 60_000,
                })
                .map_err(|_| LiveError::Config)?,
            )
        } else {
            None
        };
        let router_receiver = RouterReceiver::new(X25519Private::from_bytes(
            &engine.encryption_key().to_bytes(),
        ));
        let lookup_replies = OneWayLookupRegistry::new(256).map_err(|_| LiveError::Config)?;
        if let Some(family) = family_name.as_ref() {
            family_members.insert(local_id, family.clone());
        }
        let trusted_families: BTreeSet<String> = trusted_family_names.into_iter().collect();
        Ok(Self {
            engine,
            router_receiver,
            lookup_replies,
            build_replies: BTreeMap::new(),
            clock,
            poll,
            events,
            listener,
            listen_addr,
            control_listener: None,
            control,
            control_conns: BTreeMap::new(),
            next_control_id: 0,
            control_tls_listener: None,
            control_tls_config: None,
            control_tls_conns: BTreeMap::new(),
            next_tls_control_id: 1,
            web_console,
            web_conns: BTreeMap::new(),
            next_web_id: 1,
            torrent_servers: Vec::new(),
            torrent_conns: BTreeMap::new(),
            next_torrent_conn_id: 1,
            torrent_tunnels: Vec::new(),
            torrent_tracker_tasks: Vec::new(),
            torrent_peer_tasks: Vec::new(),
            torrent_inbound_tasks: Vec::new(),
            torrent_magnet_tasks: Vec::new(),
            torrent_datagrams: Vec::new(),
            next_torrent_tracker_tx: 1,
            torrent_dht: BTreeMap::new(),
            connections: BTreeMap::new(),
            by_peer: BTreeMap::new(),
            next_connection_id: 0,
            settings,
            online: true,
            local_record,
            replay,
            received: Vec::new(),
            pending_outbound: Vec::new(),
            deferred_outbound: Vec::new(),
            lookups: BTreeMap::new(),
            lookup_results: Vec::new(),
            local_destinations,
            remote_destinations: BTreeMap::new(),
            blinded_destinations: BTreeMap::new(),
            remote_lease_cursor: BTreeMap::new(),
            family_certs,
            trusted_families,
            family_members,
            floodfill: FloodfillState::new(config_state.floodfill),
            inbound_lease_cursor: 0,
            last_leaseset_publish: None,
            leaseset_published: BTreeMap::new(),
            leaseset_withdrawn: BTreeSet::new(),
            destination_pending: BTreeMap::new(),
            destination_replies: BTreeMap::new(),
            destination_handshake_payloads: BTreeMap::new(),
            destination_sessions: BTreeMap::new(),
            destination_session_runtime: BTreeMap::new(),
            destination_received: Vec::new(),
            next_session: 1,
            streams: BTreeMap::new(),
            stream_index: BTreeMap::new(),
            stream_accepted: Vec::new(),
            stream_pongs: Vec::new(),
            stream_admissions: BTreeMap::new(),
            outbound_pool,
            inbound_pending: BTreeMap::new(),
            inbound_ready: BTreeMap::new(),
            inbound_next_attempt: Instant::now(),
            destination_pools: BTreeMap::new(),
            publication,
            publish_pending: None,
            publish_results: Vec::new(),
            last_dial: Instant::now(),
            nat_pmp: None,
            upnp: None,
            transit,
            endpoint_reassembly,
            last_refresh: Instant::now(),
            last_router_info_publish: Instant::now(),
            discovery_queue: VecDeque::new(),
            discovered_queued: BTreeSet::new(),
            last_exploration: Instant::now(),
            last_discovery: Instant::now(),
            dial_cursor: 0,
            floodfill_count_cache: None,
            tunnel_peer_cache: None,
            last_netdb_status_refresh: Instant::now()
                .checked_sub(Duration::from_secs(30))
                .unwrap_or_else(Instant::now),
            last_cache_save: Instant::now(),
            last_summary_log: Instant::now(),
            started: Instant::now(),
            config: config_state,
            config_path,
            address_book,
            addressbook_subscription_urls,
            addressbook_subscription_index: 0,
            addressbook_subscription: None,
            addressbook_subscription_next_attempt: Instant::now(),
            socks_listener: None,
            http_listener: None,
            sam_listener: None,
            i2cp_listener: None,
            bob_listener: None,
            bob_destinations: BTreeMap::new(),
            bob_proxy_listeners: BTreeMap::new(),
            next_bob_proxy: 1,
            tcp_forwarder: TcpForwarder::new(1024).map_err(|_| LiveError::Config)?,
            tcp_forwards: BTreeMap::new(),
            stopped_services: BTreeMap::new(),
            udp_forwarder: UdpForwarder::new(),
            udp_listeners: BTreeMap::new(),
            sam_udp: None,
            sam_sessions: BTreeMap::new(),
            client_conns: BTreeMap::new(),
            next_client_id: 1,
            socks_outproxy: None,
            stream_policies: BTreeMap::new(),
            ntp,
            ntp_offset_ms: 0,
            wall_floor_ms: AtomicU64::new(0),
            peer_time,
            ssu2,
            geoip,
            geoip_view,
            shutdown_requested: false,
            restart_requested: false,
        })
    }

    pub fn listener_addr(&self) -> SocketAddr {
        self.listen_addr
    }
    pub fn ntcp_listener_addr(&self) -> Option<SocketAddr> {
        self.listener
            .as_ref()
            .and_then(|listener| listener.local_addr().ok())
    }
    pub fn identity(&self) -> RouterHash {
        self.engine.identity()
    }
    pub fn network(&self) -> u8 {
        self.engine.network()
    }
    pub fn floodfill_enabled(&self) -> bool {
        self.floodfill.enabled()
    }
    pub fn floodfill_metrics(&self) -> FloodfillMetrics {
        self.floodfill.metrics()
    }
    pub fn descriptor(&self) -> &[u8] {
        &self.local_record
    }
    pub fn established_peers(&self) -> Vec<RouterHash> {
        let mut peers: Vec<RouterHash> = self
            .connections
            .values()
            .filter(|connection| matches!(connection.state, State::Data { .. }))
            .filter_map(|connection| connection.peer)
            .collect();
        for peer in self.ssu2_established_peers() {
            if !peers.contains(&peer) {
                peers.push(peer);
            }
        }
        peers
    }
    pub fn connection_count(&self) -> usize {
        self.connections.len()
    }
    pub fn take_received(&mut self) -> Vec<ReceivedMessage> {
        std::mem::take(&mut self.received)
    }
    pub fn shutdown_requested(&self) -> bool {
        self.shutdown_requested
    }
    pub fn restart_requested(&self) -> bool {
        self.restart_requested
    }
    pub fn is_online(&self) -> bool {
        self.online
    }

    /// Disconnect or resume router transports. Suspending closes NTCP2/SSU2
    /// sessions, clears pending SSU2 handshake state and resets tunnel pools;
    /// local listeners/control services stay bound.
    pub fn set_online(&mut self, online: bool) {
        if self.online == online {
            return;
        }
        self.online = online;
        if !online {
            let connections: Vec<Connection> = std::mem::take(&mut self.connections)
                .into_values()
                .collect();
            for connection in connections {
                self.close_connection(connection);
            }
            self.by_peer.clear();
            self.ssu2_disconnect_all();
            if let Some(mut pool) = self.outbound_pool.take() {
                pool.shutdown();
            }
            self.inbound_pending.clear();
            self.inbound_ready.clear();
            for pool in self.destination_pools.values_mut() {
                pool.outbound.shutdown();
                pool.inbound_pending.clear();
                pool.inbound_ready.clear();
                pool.inbound_next_attempt = Instant::now();
            }
            self.build_replies.clear();
            self.inbound_next_attempt = Instant::now();
            self.last_dial = Instant::now();
            self.note_log("info", "transport", "network suspended (SIGTSTP)");
        } else {
            if self.settings.tunnel_quantity > 0 {
                match Pool::new(
                    self.identity(),
                    self.settings.tunnel_quantity,
                    self.settings.tunnel_hops,
                ) {
                    Ok(pool) => self.outbound_pool = Some(pool),
                    Err(_) => self.note_log(
                        "warn",
                        "tunnel",
                        "failed to rebuild outbound pool after resume",
                    ),
                }
            }
            let router = self.identity();
            for pool in self.destination_pools.values_mut() {
                if let Ok(replacement) = Pool::new_configured(
                    router,
                    usize::from(pool.options.outbound.quantity),
                    usize::from(pool.options.outbound.length),
                    pool.options.outbound.variance,
                    pool.options.min_latency_ms,
                    pool.options.max_latency_ms,
                ) {
                    pool.outbound = replacement;
                }
                pool.inbound_next_attempt = Instant::now();
            }
            self.last_dial = Instant::now()
                .checked_sub(Duration::from_secs(3))
                .unwrap_or_else(Instant::now);
            self.note_log("info", "transport", "network resumed (SIGCONT)");
            if self.settings.auto_dial > 0 {
                let _ = self.connect_known_peers(self.settings.auto_dial);
                self.last_dial = Instant::now();
            }
        }
    }

    fn signal_tick(&mut self) {
        let Some(state) = self.settings.sigtstp_state.clone() else {
            return;
        };
        let online = state.load(Ordering::SeqCst) != 0;
        if online != self.online {
            self.set_online(online);
        }
    }

    pub fn transit_enabled(&self) -> bool {
        self.transit.is_some()
    }

    pub fn transit_tunnel_count(&self) -> usize {
        self.transit.as_ref().map_or(0, Registry::active_count)
    }
    pub fn ntp_active(&self) -> bool {
        self.ntp.is_some()
    }
    pub fn control_connections(&self) -> usize {
        self.control_conns.len()
    }

    /// Poll until control shutdown or restart is requested and response/flush
    /// grace ends.
    pub fn serve_until_shutdown(&mut self, grace: Duration) -> Result<(), LiveError> {
        let mut requested_at: Option<Instant> = None;
        loop {
            self.poll_once(Duration::from_millis(100))?;
            if self.shutdown_requested || self.restart_requested {
                let started = *requested_at.get_or_insert_with(Instant::now);
                if self.control_conns.is_empty() || started.elapsed() >= grace {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Attach the bounded Unix control socket to the same poll loop.
    pub fn attach_control_socket(&mut self, listener: StdUnixListener) -> Result<(), LiveError> {
        listener.set_nonblocking(true)?;
        let mut listener = UnixListener::from_std(listener);
        self.poll
            .registry()
            .register(&mut listener, TOKEN_CONTROL_LISTENER, Interest::READABLE)?;
        self.control_listener = Some(listener);
        let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
        let geoip_view = self.geoip_view.clone();
        let had_control = self.control.is_some();
        let control = self.control.get_or_insert_with(Control::local);
        control.set_router_info(env!("CARGO_PKG_VERSION"), "live", 0);
        control.set_tunnel_config(tunnel_config_view_from_path(
            self.config.tun_conf.as_deref(),
        ));
        control.set_geoip_status(geoip_view);
        if !had_control {
            control.push_log(now, "info", "router", "live runtime started");
        }
        Ok(())
    }

    fn random_message_id() -> Result<MessageId, LiveError> {
        for _ in 0..8 {
            let bytes: [u8; 4] =
                ghosts_i2p_crypto::modern::rng::random_array().map_err(|_| LiveError::Entropy)?;
            let value = u32::from_be_bytes(bytes);
            if value != 0 {
                return Ok(MessageId::new(value));
            }
        }
        Err(LiveError::Entropy)
    }

    fn queue_i2np(
        &mut self,
        peer: RouterHash,
        kind: Kind,
        payload: &[u8],
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let message = Message::new(kind, Self::random_message_id()?, expires, payload)?;
        self.pending_outbound.push(PendingOutbound {
            peer,
            kind: message.kind(),
            id: message.id(),
            expires: message.expires(),
            payload: message.payload().to_vec(),
        });
        Ok(())
    }

    fn queue_tunnelled_message(
        &mut self,
        from: RouterHash,
        tunnel: TunnelId,
        inner: &Message<'_>,
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        if !self.is_trusted_router(&from) {
            return Ok(());
        }
        if from == self.identity() {
            let mono = self.mono()?;
            if let Some(registry) = self.transit.as_mut()
                && let Ok(frames) = registry.gateway_message(tunnel, inner, wall, mono)
            {
                for (router, frame) in frames {
                    let forwarded = Message::parse(Format::Full, &frame)?;
                    self.pending_outbound.push(PendingOutbound {
                        peer: router,
                        kind: forwarded.kind(),
                        id: forwarded.id(),
                        expires: forwarded.expires(),
                        payload: forwarded.payload().to_vec(),
                    });
                }
            }
            return Ok(());
        }
        if self.by_peer.contains_key(&from) || self.ssu2_handle(&from).is_some() {
            let wrapped = tunnel_gateway(tunnel, inner)?;
            return self.queue_i2np(from, Kind::TunnelGateway, &wrapped, wall);
        }
        match self.send_to_lease(from, tunnel, inner) {
            Ok(_) | Err(LiveError::NoTunnel) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn queue_lookup_reply(
        &mut self,
        from: RouterHash,
        tunnel: Option<TunnelId>,
        kind: Kind,
        payload: &[u8],
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        if !self.is_trusted_router(&from) {
            return Ok(());
        }
        let Some(tunnel) = tunnel else {
            return self.queue_i2np(from, kind, payload, wall);
        };
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let inner = Message::new(kind, Self::random_message_id()?, expires, payload)?;
        self.queue_tunnelled_message(from, tunnel, &inner, wall)
    }

    fn lookup_lease_answer(
        &mut self,
        key: Hash32,
        wall: Timestamp,
    ) -> Result<Option<(Kind, Vec<u8>)>, LiveError> {
        if let Some(raw) = self.engine.get_lease_set(key, wall)? {
            let payload = database_store(STANDARD, &raw, None)?;
            return Ok(Some((Kind::DatabaseStore, payload)));
        }
        if let Some((kind, raw)) = self.floodfill.get_lease(key, wall) {
            let raw = raw.to_vec();
            let payload = database_store(kind, &raw, None)?;
            return Ok(Some((Kind::DatabaseStore, payload)));
        }
        Ok(None)
    }

    fn legacy_router_lookup_hints(
        &mut self,
        lookup: &Lookup<'_>,
        local_id: RouterHash,
        wall: Timestamp,
    ) -> Result<Vec<RouterHash>, LiveError> {
        let mut routers: Vec<RouterHash> = self
            .engine
            .stored_routers(wall)?
            .into_iter()
            .map(|(id, _)| id)
            .filter(|id| {
                *id != local_id
                    && *id != lookup.from
                    && !lookup.excluded.contains(id)
                    && id.as_bytes() != lookup.key.as_bytes()
            })
            .collect();
        routers.truncate(3);
        Ok(routers)
    }

    fn lookup_answer_payload(
        &mut self,
        lookup: &Lookup<'_>,
        wall: Timestamp,
    ) -> Result<Option<(Kind, Vec<u8>)>, LiveError> {
        let local_hash = Hash32::from_bytes(*self.identity().as_bytes());
        let local_id = self.identity();
        match lookup.kind {
            LookupKind::LeaseSet => {
                if let Some(answer) = self.lookup_lease_answer(lookup.key, wall)? {
                    return Ok(Some(answer));
                }
                let routers = if self.floodfill.enabled() {
                    self.closest_floodfill_hints(lookup.key, lookup.from, &lookup.excluded, wall)?
                } else {
                    Vec::new()
                };
                let reply = SearchReply {
                    key: lookup.key,
                    routers,
                    from: local_id,
                };
                Ok(Some((Kind::DatabaseSearchReply, reply.encode()?)))
            }
            LookupKind::Exploratory if self.floodfill.enabled() => {
                let routers =
                    self.exploratory_hints(lookup.key, lookup.from, &lookup.excluded, wall)?;
                let reply = SearchReply {
                    key: lookup.key,
                    routers,
                    from: local_id,
                };
                Ok(Some((Kind::DatabaseSearchReply, reply.encode()?)))
            }
            LookupKind::Normal | LookupKind::RouterInfo | LookupKind::Exploratory => {
                let record = if lookup.key == local_hash {
                    (!self.config.trust_hidden).then(|| self.local_record.clone())
                } else {
                    self.engine
                        .get_router(RouterHash::from_bytes(*lookup.key.as_bytes()), wall)
                        .ok()
                        .flatten()
                };
                if let Some(record) = record {
                    let payload = database_store(0, &record, None)?;
                    return Ok(Some((Kind::DatabaseStore, payload)));
                }
                if lookup.kind == LookupKind::Normal
                    && self.floodfill.enabled()
                    && let Some(answer) = self.lookup_lease_answer(lookup.key, wall)?
                {
                    return Ok(Some(answer));
                }
                let routers = if self.floodfill.enabled() {
                    self.closest_floodfill_hints(lookup.key, lookup.from, &lookup.excluded, wall)?
                } else {
                    self.legacy_router_lookup_hints(lookup, local_id, wall)?
                };
                let reply = SearchReply {
                    key: lookup.key,
                    routers,
                    from: local_id,
                };
                Ok(Some((Kind::DatabaseSearchReply, reply.encode()?)))
            }
        }
    }

    fn handle_lookup_request(
        &mut self,
        lookup: &Lookup<'_>,
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        if !self.is_trusted_router(&lookup.from) {
            return Ok(());
        }
        let floodfill = self.floodfill.enabled();
        if floodfill && !self.floodfill.allow_lookup(Instant::now()) {
            return Ok(());
        }
        match &lookup.encryption {
            None => {
                if let Some((kind, payload)) = self.lookup_answer_payload(lookup, wall)? {
                    if floodfill {
                        self.floodfill
                            .note_lookup_answer(kind == Kind::DatabaseSearchReply);
                    }
                    self.queue_lookup_reply(lookup.from, lookup.tunnel, kind, &payload, wall)?;
                }
            }
            Some(ReplyEncryption::Ecies { session, tags }) => {
                if !matches!(lookup.kind, LookupKind::RouterInfo | LookupKind::LeaseSet) {
                    return Ok(());
                }
                let Some(tunnel) = lookup.tunnel else {
                    return Ok(());
                };
                let Some(&tag) = tags.first() else {
                    return Ok(());
                };
                let Some((kind, payload)) = self.lookup_answer_payload(lookup, wall)? else {
                    return Ok(());
                };
                if floodfill {
                    self.floodfill
                        .note_lookup_answer(kind == Kind::DatabaseSearchReply);
                }
                let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
                let reply = Message::new(kind, Self::random_message_id()?, expires, &payload)?;
                let key = OneWayReplyKey::new(Zeroizing::new(**session), tag)
                    .map_err(|_| LiveError::Encrypted)?;
                let wire = key
                    .seal(reply, wall, MAX_PAYLOAD)
                    .map_err(|_| LiveError::Encrypted)?;
                let outer = Message::new(Kind::Garlic, Self::random_message_id()?, expires, &wire)?;
                self.queue_tunnelled_message(lookup.from, tunnel, &outer, wall)?;
            }
            Some(ReplyEncryption::Legacy { .. }) => {}
        }
        Ok(())
    }

    fn process_build_reply_garlic(
        &mut self,
        message: &Message<'_>,
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        if self.build_replies.is_empty() || message.kind() != Kind::Garlic {
            return Ok(());
        }
        let tag = match message.decode(wall)? {
            Payload::Garlic(data) if data.len() >= 8 => {
                let mut tag = [0u8; 8];
                tag.copy_from_slice(&data[..8]);
                tag
            }
            _ => return Ok(()),
        };
        if !self.build_replies.contains_key(&tag) {
            return Ok(());
        }
        let mono = self.mono()?;
        let (opened, spent) = {
            let pending = self.build_replies.get_mut(&tag).expect("checked");
            let opened = pending.open(message, wall, mono, |inner| {
                (
                    inner.kind(),
                    inner.id(),
                    inner.expires(),
                    inner.payload().to_vec(),
                )
            });
            let spent = match &opened {
                Ok(_) => true,
                Err(_) => matches!(pending.expire(mono), Ok(true)),
            };
            (opened, spent)
        };
        if spent {
            self.build_replies.remove(&tag);
        }
        let Ok((kind, id, expires, payload)) = opened else {
            return Ok(());
        };
        if kind != Kind::ShortTunnelBuildReply {
            return Ok(());
        }
        let inner = Message::new(kind, id, expires, &payload)?;
        let _ = self.finish_outbound_tunnel(&inner, wall, mono);
        Ok(())
    }

    fn process_router_garlic(
        &mut self,
        message: &Message<'_>,
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        let opened = self.router_receiver.open(message, wall, |inner| {
            (
                inner.kind(),
                inner.id(),
                inner.expires(),
                inner.payload().to_vec(),
            )
        });
        let Ok((kind, id, expires, payload)) = opened else {
            return Ok(());
        };
        if kind != Kind::DatabaseLookup {
            return Ok(());
        }
        let inner = Message::new(kind, id, expires, &payload)?;
        if let Payload::Lookup(lookup) = inner.decode(wall)? {
            self.handle_lookup_request(&lookup, wall)?;
        }
        Ok(())
    }

    fn decrypt_encrypted_leaseset(
        &self,
        raw: &[u8],
        lookup: &EncryptedLeaseSetLookup,
        wall: Timestamp,
    ) -> Result<Vec<u8>, LiveError> {
        let set = EncryptedLeaseSet::parse(raw)?;
        let decrypted = set.decrypt(
            &lookup.blinded,
            lookup.secret.as_ref(),
            wall,
            Duration::from_secs(120),
        )?;
        if decrypted.store_type != STANDARD {
            return Err(LiveError::Config);
        }
        Ok(decrypted.body)
    }

    fn commit_decrypted_leaseset(
        &mut self,
        mut job: LookupJob,
        key: Hash32,
        inner: Vec<u8>,
        wall: Timestamp,
        blinded: BlindedPublicKey,
    ) -> Result<(), LiveError> {
        let parsed = LeaseSet::parse(STANDARD, &inner)?;
        let destination = Hash32::from_bytes(*parsed.identity().ident_hash().as_bytes());
        if self.engine.admit_lease_set(&inner, wall).is_ok() {
            self.remember_remote_leaseset(&inner, wall);
        }
        if self.blinded_destinations.len() >= 4096
            && !self.blinded_destinations.contains_key(blinded.public_key())
            && let Some(oldest) = self.blinded_destinations.keys().next().copied()
        {
            self.blinded_destinations.remove(&oldest);
        }
        self.blinded_destinations
            .insert(*blinded.public_key(), destination);
        if let Some(old) = job.encrypted.take() {
            self.lookup_replies.cancel(old);
        }
        let _ = self.engine.requests.cancel(job.ticket);
        let _ = key;
        self.lookup_results
            .push((RouterHash::from_bytes(*destination.as_bytes()), true));
        Ok(())
    }

    fn accept_encrypted_leaseset(
        &mut self,
        store_key: Hash32,
        raw: &[u8],
        wall: Timestamp,
    ) -> Result<bool, LiveError> {
        let Some(mut job) = self.lookups.remove(&store_key) else {
            return Ok(false);
        };
        let Some(info) = job.encrypted_lease_set.take() else {
            self.lookups.insert(store_key, job);
            return Ok(false);
        };
        let blinded = info.blinded;
        match self.decrypt_encrypted_leaseset(raw, &info, wall) {
            Ok(inner) => {
                self.commit_decrypted_leaseset(job, store_key, inner, wall, blinded)?;
                Ok(true)
            }
            Err(error) => {
                let mono = self.mono()?;
                if let Some(attempt) = job.current_attempt.take() {
                    let _ = self.engine.requests.failed(attempt, mono);
                }
                job.encrypted_lease_set = Some(info);
                self.lookups.insert(store_key, job);
                Err(error)
            }
        }
    }

    fn process_encrypted_lookup_reply(
        &mut self,
        message: &Message<'_>,
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        let mono = self.mono()?;
        let Ok(completion) = self.lookup_replies.open(message, wall, mono) else {
            return Ok(());
        };
        let Some(key) = self
            .lookups
            .iter()
            .find_map(|(key, job)| (job.encrypted == Some(completion.attempt)).then_some(*key))
        else {
            return Ok(());
        };
        let Some(mut job) = self.lookups.remove(&key) else {
            return Ok(());
        };
        job.encrypted = None;
        let Some(attempt) = job.current_attempt.take() else {
            self.lookups.insert(key, job);
            return Ok(());
        };
        let lease_set_lookup = job.lease_set;
        let reply_gateway = self
            .inbound_lease_for(job.local_destination)
            .map(|(gateway, _)| gateway);
        if let Ok(OneWayAnswer::EncryptedLeases(raw)) = &completion.answer {
            let Some(info) = job.encrypted_lease_set.take() else {
                let _ = self.engine.requests.failed(attempt, mono);
                self.lookups.insert(key, job);
                return Ok(());
            };
            let blinded = info.blinded;
            match self.decrypt_encrypted_leaseset(raw, &info, wall) {
                Ok(inner) => {
                    self.commit_decrypted_leaseset(job, key, inner, wall, blinded)?;
                    return Ok(());
                }
                Err(_) => {
                    let _ = self.engine.requests.failed(attempt, mono);
                    job.encrypted_lease_set = Some(info);
                    self.lookups.insert(key, job);
                    return Ok(());
                }
            }
        }
        match completion.answer {
            Ok(OneWayAnswer::Hints(hints)) => {
                self.note_discovered_routers(&hints.routers, Some(attempt.peer()), wall);
                let stored: Vec<RouterHash> = self
                    .engine
                    .stored_routers(wall)?
                    .into_iter()
                    .map(|(id, _)| id)
                    .collect();
                let restricted = self.trust_restricted();
                let trust = self.config.trust_routers.clone();
                let trusted_family_members: BTreeSet<RouterHash> = if restricted {
                    self.family_members
                        .iter()
                        .filter(|(_, family)| self.trusted_families.contains(*family))
                        .map(|(peer, _)| *peer)
                        .collect()
                } else {
                    BTreeSet::new()
                };
                let local_id = self.identity();
                let accepted = self.engine.requests.search_reply(
                    attempt,
                    attempt.peer(),
                    &hints,
                    mono,
                    |candidate| {
                        if candidate == local_id
                            || reply_gateway == Some(candidate)
                            || (restricted
                                && !trust.contains(&candidate)
                                && !trusted_family_members.contains(&candidate))
                        {
                            return false;
                        }
                        lease_set_lookup || stored.contains(&candidate)
                    },
                );
                if accepted.is_err() {
                    let _ = self.engine.requests.failed(attempt, mono);
                }
            }
            Ok(OneWayAnswer::Router(raw)) => {
                let observed = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
                if self
                    .admit_router_record_observed(observed, &raw, wall)
                    .is_err()
                {
                    let _ = self.engine.requests.failed(attempt, mono);
                }
            }
            Ok(OneWayAnswer::Leases(raw)) => match self.engine.admit_lease_set(&raw, wall) {
                Err(_) => {
                    let _ = self.engine.requests.failed(attempt, mono);
                }
                Ok(_) => {
                    self.remember_remote_leaseset(&raw, wall);
                }
            },
            Ok(OneWayAnswer::EncryptedLeases(_)) => {
                // Handled above before taking the mutable borrow of self.
            }
            Err(_) => {
                let _ = self.engine.requests.failed(attempt, mono);
            }
        }
        self.lookups.insert(key, job);
        Ok(())
    }

    fn peer_static_key(&mut self, peer: RouterHash, wall: Timestamp) -> Option<X25519Public> {
        let raw = self.engine.get_router(peer, wall).ok().flatten()?;
        let info = RouterInfo::parse(&raw).ok()?;
        info.verify_envelope(
            self.network(),
            wall,
            Duration::from_secs(27 * 3600),
            Duration::from_secs(120),
        )
        .ok()?;
        info.x25519_encryption_key().map(X25519Public::from_bytes)
    }

    fn send_encrypted_lookup_query(
        &mut self,
        local_destination: Option<Hash32>,
        attempt: Attempt,
        lookup: Lookup<'_>,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<Option<OneWayAttempt>, LiveError> {
        let Some(public) = self.peer_static_key(attempt.peer(), wall) else {
            return Ok(None);
        };
        let expires = Timestamp::from_millis(wall.millis().saturating_add(10_000));
        let query = OneWayQuery {
            peer: attempt.peer(),
            id: Self::random_message_id()?,
            expires,
            until: Monotonic::from_micros(mono.micros().saturating_add(10_000_000)),
            network: self.network(),
            max_age: Duration::from_secs(27 * 3600),
            future_skew: Duration::from_secs(120),
        };
        let Ok(offer) =
            self.lookup_replies
                .prepare(query, lookup, &public, wall, mono, MAX_PAYLOAD)
        else {
            return Ok(None);
        };
        let wire = offer.bytes().to_vec();
        let reply_attempt = offer.commit();
        let outer = Message::new(Kind::Garlic, Self::random_message_id()?, expires, &wire)?;
        match self.send_via_tunnel_for(local_destination, attempt.peer(), &outer) {
            Ok(sent) if sent > 0 => Ok(Some(reply_attempt)),
            _ => {
                self.lookup_replies.cancel(reply_attempt);
                Ok(None)
            }
        }
    }

    fn send_leaseset_lookup_query(
        &mut self,
        local_destination: Option<Hash32>,
        attempt: Attempt,
        lookup: Lookup<'_>,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<Option<OneWayAttempt>, LiveError> {
        if lookup.kind != LookupKind::LeaseSet {
            return Ok(None);
        }
        let expires = Timestamp::from_millis(wall.millis().saturating_add(10_000));
        let query = OneWayQuery {
            peer: attempt.peer(),
            id: Self::random_message_id()?,
            expires,
            until: Monotonic::from_micros(mono.micros().saturating_add(10_000_000)),
            network: self.network(),
            max_age: Duration::from_secs(27 * 3600),
            future_skew: Duration::from_secs(120),
        };
        let Ok(offer) = self.lookup_replies.prepare_plain(query, lookup, wall, mono) else {
            return Ok(None);
        };
        let payload = offer.bytes().to_vec();
        let reply_attempt = offer.commit();
        let Ok(message) = Message::new(
            Kind::DatabaseLookup,
            Self::random_message_id()?,
            expires,
            &payload,
        ) else {
            self.lookup_replies.cancel(reply_attempt);
            return Ok(None);
        };
        match self.send_via_tunnel_for(local_destination, attempt.peer(), &message) {
            Ok(sent) if sent > 0 => Ok(Some(reply_attempt)),
            _ => {
                self.lookup_replies.cancel(reply_attempt);
                Ok(None)
            }
        }
    }

    fn observed_ip(connection: &Connection) -> IpAddr {
        connection
            .stream
            .peer_addr()
            .map(|address| address.ip())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    fn admit_router_info(
        &mut self,
        observed_ip: IpAddr,
        record: &[u8],
        wall: Timestamp,
    ) -> Result<Change, LiveError> {
        let info = RouterInfo::parse(record)?;
        info.verify_envelope(
            self.network(),
            wall,
            Duration::from_secs(27 * 3600),
            Duration::from_secs(120),
        )?;
        let hash = RouterHash::from_bytes(*info.identity().ident_hash().as_bytes());
        let family = self.family_certs.verify_router(&info)?;
        let change = self
            .engine
            .admit_router(record, observed_ip, wall, self.mono()?)?;
        self.remember_family_member(hash, family);
        Ok(change)
    }

    fn admit_router_record_observed(
        &mut self,
        observed_ip: IpAddr,
        record: &[u8],
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        self.admit_router_info(observed_ip, record, wall)?;
        Ok(())
    }

    fn admit_peer_record(
        &mut self,
        connection: &Connection,
        record: &[u8],
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        self.admit_router_record_observed(Self::observed_ip(connection), record, wall)
    }

    fn process_transport_message(
        &mut self,
        peer: RouterHash,
        observed_ip: IpAddr,
        body: &[u8],
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        let message = Message::parse(Format::Transport, body)?;
        message.check_time(wall)?;
        self.received.push(ReceivedMessage {
            peer,
            kind: message.kind(),
            id: message.id(),
            expires: message.expires(),
            payload: message.payload().to_vec(),
        });
        match message.kind() {
            Kind::ShortTunnelBuild => {
                let mono = self.mono()?;
                if let Some((destination, pending)) = self.take_inbound_pending(message.id()) {
                    if let Ok(established) = pending.finish(&message, wall, mono) {
                        let local_id = established.local_id();
                        if let Some(destination) = destination {
                            if let Some(pool) = self.destination_pools.get_mut(&destination) {
                                if pool.inbound_ready.len() >= 64
                                    && let Some(oldest) = pool
                                        .inbound_ready
                                        .iter()
                                        .min_by_key(|(_, tunnel)| tunnel.started())
                                        .map(|(id, _)| *id)
                                {
                                    pool.inbound_ready.remove(&oldest);
                                }
                                pool.inbound_ready.insert(local_id, established);
                            }
                        } else {
                            self.inbound_ready.insert(local_id, established);
                        }
                    }
                } else {
                    let local_id = self.identity();
                    let action = relay_short_build(
                        message.payload(),
                        self.engine.encryption_key(),
                        &local_id,
                        wall,
                        mono,
                        peer,
                        self.transit.as_mut(),
                    );
                    match action {
                        Ok(action) => {
                            let expires =
                                Timestamp::from_millis(wall.millis().saturating_add(60_000));
                            match action {
                                RelayAction::Forward { next, id, payload } => {
                                    self.note_log(
                                        "debug",
                                        "transit",
                                        format!(
                                            "accepted transit build from {}; forwarding to {}",
                                            hex_bytes(peer.as_bytes()),
                                            hex_bytes(next.as_bytes())
                                        ),
                                    );
                                    let forwarded = Message::new(
                                        Kind::ShortTunnelBuild,
                                        id,
                                        expires,
                                        &payload,
                                    )?;
                                    self.pending_outbound.push(PendingOutbound {
                                        peer: next,
                                        kind: forwarded.kind(),
                                        id: forwarded.id(),
                                        expires: forwarded.expires(),
                                        payload: forwarded.payload().to_vec(),
                                    });
                                }
                                RelayAction::Reply {
                                    to,
                                    tunnel,
                                    id,
                                    payload,
                                    garlic_tag,
                                    garlic_key,
                                } => {
                                    self.note_log(
                                        "debug",
                                        "transit",
                                        format!(
                                            "accepted transit endpoint build from {}",
                                            hex_bytes(peer.as_bytes())
                                        ),
                                    );
                                    let reply = Message::new(
                                        Kind::ShortTunnelBuildReply,
                                        id,
                                        expires,
                                        &payload,
                                    )?;
                                    if to == self.identity() {
                                        if tunnel.value() == 1 {
                                            let _ = self.finish_outbound_tunnel(&reply, wall, mono);
                                        } else if let Some(registry) = self.transit.as_mut()
                                            && let Ok(frames) =
                                                registry.gateway_message(tunnel, &reply, wall, mono)
                                        {
                                            for (router, frame) in frames {
                                                let forwarded =
                                                    Message::parse(Format::Full, &frame)?;
                                                self.pending_outbound.push(PendingOutbound {
                                                    peer: router,
                                                    kind: forwarded.kind(),
                                                    id: forwarded.id(),
                                                    expires: forwarded.expires(),
                                                    payload: forwarded.payload().to_vec(),
                                                });
                                            }
                                        }
                                    } else {
                                        let key = OneWayReplyKey::new(
                                            Zeroizing::new(garlic_key),
                                            garlic_tag,
                                        )
                                        .map_err(|_| LiveError::Encrypted)?;
                                        let wire = key
                                            .seal(reply, wall, MAX_PAYLOAD)
                                            .map_err(|_| LiveError::Encrypted)?;
                                        let garlic = Message::new(
                                            Kind::Garlic,
                                            Self::random_message_id()?,
                                            expires,
                                            &wire,
                                        )?;
                                        let wrapped = tunnel_gateway(tunnel, &garlic)?;
                                        let wrapper = Message::new(
                                            Kind::TunnelGateway,
                                            Self::random_message_id()?,
                                            expires,
                                            &wrapped,
                                        )?;
                                        self.pending_outbound.push(PendingOutbound {
                                            peer: to,
                                            kind: wrapper.kind(),
                                            id: wrapper.id(),
                                            expires: wrapper.expires(),
                                            payload: wrapper.payload().to_vec(),
                                        });
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            self.note_log(
                                "debug",
                                "transit",
                                format!(
                                    "rejected transit build from {}: {error:?}",
                                    hex_bytes(peer.as_bytes())
                                ),
                            );
                        }
                    }
                }
            }
            Kind::ShortTunnelBuildReply => {
                let mono = self.mono()?;
                let _ = self.finish_outbound_tunnel(&message, wall, mono);
            }
            Kind::TunnelData => {
                let mono = self.mono()?;
                if let Payload::TunnelData { tunnel, block } = message.decode(wall)? {
                    if block.len() != 1024 {
                        return Err(LiveError::Protocol(I2npError::Length));
                    }
                    let mut cell = [0u8; 1024];
                    cell.copy_from_slice(block);
                    let opened = if let Some(ready) = self.inbound_ready.get_mut(&tunnel) {
                        Some(ready.open_cell(&mut cell, mono))
                    } else {
                        let mut result = None;
                        for pool in self.destination_pools.values_mut() {
                            if let Some(ready) = pool.inbound_ready.get_mut(&tunnel) {
                                result = Some(ready.open_cell(&mut cell, mono));
                                break;
                            }
                        }
                        result
                    };
                    if let Some(opened) = opened {
                        if opened.is_ok() {
                            self.accept_endpoint_cell(&cell, mono, wall)?;
                        }
                    } else if let Some(registry) = self.transit.as_mut() {
                        match registry.forward_message(peer, &message, wall, mono) {
                            Ok(Forwarded::Transit(next, frame)) => {
                                let forwarded = Message::parse(Format::Full, &frame)?;
                                self.pending_outbound.push(PendingOutbound {
                                    peer: next,
                                    kind: forwarded.kind(),
                                    id: forwarded.id(),
                                    expires: forwarded.expires(),
                                    payload: forwarded.payload().to_vec(),
                                });
                            }
                            Ok(Forwarded::Endpoint(cell)) => {
                                self.accept_endpoint_cell(&cell, mono, wall)?;
                            }
                            Err(_) => {}
                        }
                    }
                }
            }
            Kind::TunnelGateway => {
                let mono = self.mono()?;
                if let Payload::TunnelGateway { tunnel, inner } = message.decode(wall)? {
                    if tunnel.value() == 1 {
                        match inner.kind() {
                            Kind::Garlic => {
                                self.process_build_reply_garlic(&inner, wall)?;
                                self.process_router_garlic(&inner, wall)?;
                                self.process_encrypted_lookup_reply(&inner, wall)?;
                            }
                            Kind::ShortTunnelBuildReply => {
                                let _ = self.finish_outbound_tunnel(&inner, wall, mono);
                            }
                            _ => {}
                        }
                    } else if let Some(registry) = self.transit.as_mut()
                        && let Ok(frames) = registry.gateway_message(tunnel, &inner, wall, mono)
                    {
                        for (router, frame) in frames {
                            let forwarded = Message::parse(Format::Full, &frame)?;
                            self.pending_outbound.push(PendingOutbound {
                                peer: router,
                                kind: forwarded.kind(),
                                id: forwarded.id(),
                                expires: forwarded.expires(),
                                payload: forwarded.payload().to_vec(),
                            });
                        }
                    }
                }
            }
            Kind::DatabaseStore | Kind::DatabaseLookup | Kind::DatabaseSearchReply => {
                let payload = message.decode(wall)?;
                match payload {
                    Payload::Store(store) => {
                        self.handle_database_store(store, Some(peer), observed_ip, wall)?;
                    }
                    Payload::Lookup(lookup) => {
                        self.handle_lookup_request(&lookup, wall)?;
                    }
                    Payload::SearchReply(reply) => {
                        if let Some(mut job) = self.lookups.remove(&reply.key) {
                            let mono = self.mono()?;
                            if let Some(attempt) = job.current_attempt.take() {
                                if attempt.peer() == peer {
                                    self.note_discovered_routers(&reply.routers, Some(peer), wall);
                                    let connected = self.established_peers();
                                    let _ = self.engine.requests.search_reply(
                                        attempt,
                                        peer,
                                        &reply,
                                        mono,
                                        |candidate| connected.contains(&candidate),
                                    );
                                } else {
                                    job.current_attempt = Some(attempt);
                                }
                            }
                            self.lookups.insert(reply.key, job);
                        }
                    }
                    _ => {}
                }
            }
            Kind::DeliveryStatus => {
                let payload = message.decode(wall)?;
                let mono = self.mono()?;
                if self
                    .publication
                    .acknowledge(peer, &message, wall, mono)
                    .is_ok()
                    && let Payload::DeliveryStatus { id, .. } = payload
                    && self
                        .publish_pending
                        .as_ref()
                        .is_some_and(|(waiting_peer, token, _)| {
                            *waiting_peer == peer && *token == id
                        })
                {
                    self.publish_pending = None;
                    self.publish_results.push((peer, true));
                }
            }
            Kind::Data => {
                let _ = message.decode(wall)?;
            }
            Kind::Garlic => {
                let _ = message.decode(wall)?;
                self.process_build_reply_garlic(&message, wall)?;
                self.process_router_garlic(&message, wall)?;
                self.process_encrypted_lookup_reply(&message, wall)?;
            }
            _ => {}
        }
        Ok(())
    }

    pub fn router_count(&self) -> usize {
        self.engine.router_count()
    }

    pub fn get_router(&mut self, peer: RouterHash) -> Result<Option<Vec<u8>>, LiveError> {
        Ok(self.engine.get_router(peer, self.wall()?)?)
    }

    pub fn create_local_destination(&mut self) -> Result<Hash32, LiveError> {
        let keys = PrivateKeys::generate(KeyRole::Destination).map_err(|_| LiveError::Entropy)?;
        let encryption = X25519Private::generate().map_err(|_| LiveError::Entropy)?;
        let hash = Hash32::from_bytes(*keys.identity().ident_hash().as_bytes());
        let listener = Listener::new(X25519Private::from_bytes(&encryption.to_bytes()));
        self.local_destinations.insert(
            hash,
            LocalDestination {
                keys,
                encryption,
                listener,
                sessions: Table::default(),
                nickname: None,
                transient: false,
            },
        );
        if let Err(error) = self.save_local_destinations() {
            self.local_destinations.remove(&hash);
            return Err(error);
        }
        Ok(hash)
    }

    pub fn save_local_destinations(&mut self) -> Result<(), LiveError> {
        let persistent = self
            .local_destinations
            .values()
            .filter(|local| !local.transient)
            .count();
        let mut bytes = Zeroizing::new(Vec::with_capacity(2 + persistent * DESTINATION_ENTRY_LEN));
        bytes.extend_from_slice(&(persistent as u16).to_be_bytes());
        for local in self
            .local_destinations
            .values()
            .filter(|local| !local.transient)
        {
            let mut secret_keys = Zeroizing::new([0u8; PrivateKeys::SERIALIZED_LEN]);
            local.keys.write_secret(&mut secret_keys);
            let lease_key = Zeroizing::new(local.encryption.to_bytes());
            bytes.extend_from_slice(&secret_keys[..]);
            bytes.extend_from_slice(&lease_key[..]);
        }
        self.engine.save_private_record(
            DESTINATIONS_RECORD,
            DESTINATIONS_KIND,
            &bytes,
            DESTINATIONS_MAX_LEN,
        )?;
        Ok(())
    }

    pub fn local_destination_count(&self) -> usize {
        self.local_destinations.len()
    }

    /// Import a caller-owned destination signing keypair into this router.
    /// Generates the destination's X25519 ratchet/encryption key and persists it.
    pub fn import_local_destination(&mut self, keys: PrivateKeys) -> Result<Hash32, LiveError> {
        let hash = Hash32::from_bytes(*keys.identity().ident_hash().as_bytes());
        if self.local_destinations.contains_key(&hash) {
            return Err(LiveError::Config);
        }
        let encryption = X25519Private::generate().map_err(|_| LiveError::Entropy)?;
        let listener = Listener::new(X25519Private::from_bytes(&encryption.to_bytes()));
        self.local_destinations.insert(
            hash,
            LocalDestination {
                keys,
                encryption,
                listener,
                sessions: Table::default(),
                nickname: None,
                transient: false,
            },
        );
        if let Err(error) = self.save_local_destinations() {
            self.local_destinations.remove(&hash);
            return Err(error);
        }
        Ok(hash)
    }

    /// Create a non-persisted local destination for transient services.
    pub fn create_transient_local_destination(&mut self) -> Result<Hash32, LiveError> {
        let keys = PrivateKeys::generate(KeyRole::Destination).map_err(|_| LiveError::Entropy)?;
        let encryption = X25519Private::generate().map_err(|_| LiveError::Entropy)?;
        let hash = Hash32::from_bytes(*keys.identity().ident_hash().as_bytes());
        let listener = Listener::new(X25519Private::from_bytes(&encryption.to_bytes()));
        self.local_destinations.insert(
            hash,
            LocalDestination {
                keys,
                encryption,
                listener,
                sessions: Table::default(),
                nickname: None,
                transient: true,
            },
        );
        Ok(hash)
    }

    /// Load a bounded destination private-key file (raw or Base64) and return
    /// its destination hash, reusing an already-loaded destination.
    pub fn load_destination_key_file(
        &mut self,
        path: &std::path::Path,
    ) -> Result<Hash32, LiveError> {
        let metadata = std::fs::symlink_metadata(path).map_err(|_| LiveError::Config)?;
        if !metadata.file_type().is_file() || metadata.len() > 4096 {
            return Err(LiveError::Config);
        }
        let raw = Zeroizing::new(std::fs::read(path).map_err(|_| LiveError::Config)?);
        let mut decoded = Zeroizing::new([0u8; PrivateKeys::SERIALIZED_LEN]);
        if raw.len() == PrivateKeys::SERIALIZED_LEN {
            decoded.copy_from_slice(&raw);
        } else {
            let text = std::str::from_utf8(&raw)
                .map_err(|_| LiveError::Config)?
                .trim();
            let written = base64_decode(
                text.as_bytes(),
                &mut decoded[..],
                Limits {
                    input: text.len(),
                    output: PrivateKeys::SERIALIZED_LEN,
                },
            )
            .map_err(|_| LiveError::Config)?;
            if written != PrivateKeys::SERIALIZED_LEN {
                return Err(LiveError::Config);
            }
        }
        let keys = PrivateKeys::from_bytes(KeyRole::Destination, &decoded[..])
            .map_err(|_| LiveError::Config)?;
        let hash = Hash32::from_bytes(*keys.identity().ident_hash().as_bytes());
        if self.local_destinations.contains_key(&hash) {
            return Ok(hash);
        }
        self.import_local_destination(keys)
    }

    /// Return the first persisted local destination, creating one if none exist.
    pub fn ensure_local_destination(&mut self) -> Result<Hash32, LiveError> {
        if let Some(hash) = self
            .local_destinations
            .iter()
            .find_map(|(&hash, local)| (!local.transient).then_some(hash))
        {
            return Ok(hash);
        }
        self.create_local_destination()
    }

    /// Public destination identity bytes (standard base64 input for SAM).
    pub fn local_destination_public(&self, destination: Hash32) -> Result<Vec<u8>, LiveError> {
        self.local_destinations
            .get(&destination)
            .map(|local| local.keys.identity().to_bytes())
            .ok_or(LiveError::NotConfigured)
    }

    fn note_log(&mut self, level: &str, source: &str, message: impl Into<String>) {
        let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
        if let Some(control) = self.control.as_mut() {
            control.push_log(now, level, source, message);
        }
    }

    /// Append one redacted log entry through the live control/log sink.
    pub fn log_event(&mut self, level: &str, source: &str, message: impl Into<String>) {
        self.note_log(level, source, message);
    }

    fn country_for_ip(&self, ip: Option<IpAddr>) -> (String, String) {
        if let Some(country) = ip.and_then(|ip| self.geoip.as_ref()?.lookup_ip(ip)) {
            return (country.iso.clone(), country.name.clone());
        }
        ("Unknown".to_owned(), "Unknown".to_owned())
    }

    fn collect_peer_statuses(&mut self) -> Vec<PeerStatus> {
        let mut peers: Vec<(RouterHash, PeerStatus)> = Vec::new();
        for connection in self.connections.values() {
            if !matches!(connection.state, State::Data { .. }) {
                continue;
            }
            let Some(peer) = connection.peer else {
                continue;
            };
            let address = connection.stream.peer_addr().ok();
            let (country, country_name) = self.country_for_ip(address.map(|value| value.ip()));
            peers.push((
                peer,
                PeerStatus {
                    router: hex_bytes(peer.as_bytes()),
                    transport: "ntcp2".to_owned(),
                    endpoint: address
                        .map(|address| address.to_string())
                        .unwrap_or_default(),
                    country,
                    country_name,
                    caps: String::new(),
                    version: String::new(),
                    addresses: 0,
                },
            ));
        }
        for (peer, address) in self.ssu2_established_socket_endpoints() {
            let (country, country_name) = self.country_for_ip(Some(address.ip()));
            peers.push((
                peer,
                PeerStatus {
                    router: hex_bytes(peer.as_bytes()),
                    transport: "ssu2".to_owned(),
                    endpoint: address.to_string(),
                    country,
                    country_name,
                    caps: String::new(),
                    version: String::new(),
                    addresses: 0,
                },
            ));
        }
        let wall = self.wall().unwrap_or(Timestamp::from_millis(0));
        for (peer, status) in &mut peers {
            if let Ok(Some(raw)) = self.engine.get_router(*peer, wall)
                && let Ok(info) = RouterInfo::parse(&raw)
            {
                status.caps = info
                    .options()
                    .get("caps")
                    .copied()
                    .unwrap_or_default()
                    .to_owned();
                status.version = info
                    .options()
                    .get("router.version")
                    .or_else(|| info.options().get("v"))
                    .copied()
                    .unwrap_or_default()
                    .to_owned();
                status.addresses = info.addresses().len() as u64;
            }
        }
        peers.into_iter().map(|(_, status)| status).collect()
    }

    /// Build the cached public NetDb router list for the dedicated NetDb page.
    /// Runs at most every 30 seconds so the UI can page/filter thousands of
    /// routers without reparsing the whole store on every event-loop wake.
    fn netdb_status_tick(&mut self) -> Result<(), LiveError> {
        if self.last_netdb_status_refresh.elapsed() < Duration::from_secs(30) {
            return Ok(());
        }
        self.last_netdb_status_refresh = Instant::now();
        let wall = self.wall()?;
        let records = self.engine.stored_routers(wall)?;
        let mut routers = Vec::with_capacity(records.len());
        for (peer, raw) in records {
            let Ok(info) = RouterInfo::parse(&raw) else {
                continue;
            };
            let caps = info
                .options()
                .get("caps")
                .copied()
                .unwrap_or_default()
                .to_owned();
            let version = info
                .options()
                .get("router.version")
                .or_else(|| info.options().get("v"))
                .copied()
                .unwrap_or_default()
                .to_owned();
            let mut endpoint = String::new();
            let mut observed_ip = None;
            for address in info.addresses() {
                if !matches!(address.transport, Transport::Ntcp2 | Transport::Ssu2) {
                    continue;
                }
                let Ok(checked) =
                    address.check_with_reserved_policy(wall, self.config.reservedrange)
                else {
                    continue;
                };
                let Some(address_endpoint) = checked.endpoint else {
                    continue;
                };
                if observed_ip.is_none() {
                    observed_ip = Some(address_endpoint.ip());
                }
                if endpoint.is_empty() {
                    let label = match address.transport {
                        Transport::Ntcp2 => "ntcp2",
                        Transport::Ssu2 => "ssu2",
                        _ => "addr",
                    };
                    endpoint = format!("{label} {address_endpoint}");
                }
            }
            let (country, country_name) = self.country_for_ip(observed_ip);
            let floodfill = caps.contains('f') && !caps.contains('H');
            let connected = self.by_peer.contains_key(&peer) || self.ssu2_handle(&peer).is_some();
            routers.push(NetDbRouterStatus {
                router: hex_bytes(peer.as_bytes()),
                country,
                country_name,
                caps,
                version,
                endpoint,
                addresses: info.addresses().len() as u64,
                age_seconds: wall.seconds().saturating_sub(info.published().seconds()),
                floodfill,
                connected,
            });
        }
        if let Some(control) = self.control.as_mut() {
            control.set_netdb_router_statuses(routers);
        }
        Ok(())
    }

    fn collect_service_statuses(&self) -> Vec<ServiceStatus> {
        let mut services = Vec::new();
        let mut fixed = |name: &str, kind: &str, listener: &Option<ServiceListener>| {
            if let Some(listener) = listener {
                services.push(ServiceStatus {
                    name: name.to_owned(),
                    kind: kind.to_owned(),
                    enabled: true,
                    listen: listener
                        .listener
                        .local_addr()
                        .map(|address| address.to_string())
                        .unwrap_or_default(),
                    local_destination: b32_destination(listener.local_destination)
                        .unwrap_or_default(),
                    target: String::new(),
                    acl: "local service".to_owned(),
                    max_connections: 0,
                    allowed_peers: Vec::new(),
                });
            }
        };
        fixed("SOCKS", "socks", &self.socks_listener);
        fixed("HTTP proxy", "http", &self.http_listener);
        fixed("SAM", "sam", &self.sam_listener);
        fixed("I2CP", "i2cp", &self.i2cp_listener);
        if let Some(listener) = &self.bob_listener {
            services.push(ServiceStatus {
                name: "BOB".to_owned(),
                kind: "bob".to_owned(),
                enabled: true,
                listen: listener
                    .local_addr()
                    .map(|address| address.to_string())
                    .unwrap_or_default(),
                local_destination: String::new(),
                target: String::new(),
                acl: "local service".to_owned(),
                max_connections: 0,
                allowed_peers: Vec::new(),
            });
        }
        for proxy in self.bob_proxy_listeners.values() {
            services.push(ServiceStatus {
                name: format!("BOB {}", proxy.nickname),
                kind: match proxy.kind {
                    client::ServiceKind::Socks => "socks".to_owned(),
                    client::ServiceKind::Http => "http".to_owned(),
                    _ => "bob-proxy".to_owned(),
                },
                enabled: true,
                listen: proxy
                    .listener
                    .local_addr()
                    .map(|address| address.to_string())
                    .unwrap_or_default(),
                local_destination: b32_destination(proxy.local_destination).unwrap_or_default(),
                target: String::new(),
                acl: "bob proxy".to_owned(),
                max_connections: 0,
                allowed_peers: Vec::new(),
            });
        }
        for (id, forward) in &self.tcp_forwards {
            let config = self.tcp_forwarder.forward(*id);
            let (name, listen, local_destination, target, acl, max_connections, allowed_peers) =
                if let Some(config) = config {
                    let target = match &config.target {
                        ghosts_i2p_client::tcp_tunnel::Target::Destination { hash, port } => {
                            let b32 = b32_destination(Hash32::from_bytes(*hash.as_bytes()))
                                .unwrap_or_default();
                            format!("{b32}:{port}")
                        }
                        ghosts_i2p_client::tcp_tunnel::Target::Local(address) => {
                            address.to_string()
                        }
                    };
                    let acl = match &config.allowed_peers {
                        None => "open".to_owned(),
                        Some(peers) => format!("allowlist:{}", peers.len()),
                    };
                    (
                        config.name.clone(),
                        config.listen.to_string(),
                        b32_destination(forward.local_destination).unwrap_or_default(),
                        target,
                        acl,
                        config.max_connections,
                        config
                            .allowed_peers
                            .as_deref()
                            .map(acl_peer_strings)
                            .unwrap_or_default(),
                    )
                } else {
                    let target = match &forward.target {
                        TcpForwardTarget::Destination { hash } => b32_destination(*hash)
                            .map(|b32| format!("{b32}:0"))
                            .unwrap_or_default(),
                        TcpForwardTarget::Local(address) => address.to_string(),
                        TcpForwardTarget::BobInbound => "bob-inbound".to_owned(),
                        TcpForwardTarget::BobServer { target, quiet } => {
                            format!("{target}{}", if *quiet { " quiet" } else { "" })
                        }
                    };
                    (
                        format!("TCP forward {id}"),
                        forward
                            .listener
                            .as_ref()
                            .and_then(|listener| listener.local_addr().ok())
                            .map(|address| address.to_string())
                            .unwrap_or_default(),
                        b32_destination(forward.local_destination).unwrap_or_default(),
                        target,
                        "open".to_owned(),
                        0,
                        Vec::new(),
                    )
                };
            services.push(ServiceStatus {
                name,
                kind: match forward.target {
                    TcpForwardTarget::Destination { .. } => "tcp-client".to_owned(),
                    TcpForwardTarget::Local(_) => "tcp-server".to_owned(),
                    TcpForwardTarget::BobInbound | TcpForwardTarget::BobServer { .. } => {
                        "bob".to_owned()
                    }
                },
                enabled: forward.listener.is_some()
                    || matches!(
                        forward.target,
                        TcpForwardTarget::Local(_) | TcpForwardTarget::BobServer { .. }
                    ),
                listen,
                local_destination,
                target,
                acl,
                max_connections,
                allowed_peers,
            });
        }
        for listener in self.udp_listeners.values() {
            let b32 = b32_destination(listener.target).unwrap_or_default();
            services.push(ServiceStatus {
                name: listener.name.clone(),
                kind: "udp".to_owned(),
                enabled: true,
                listen: listener.local_addr.to_string(),
                local_destination: b32_destination(listener.local_destination).unwrap_or_default(),
                target: format!("{b32}:{}", listener.target_port),
                acl: "open".to_owned(),
                max_connections: 0,
                allowed_peers: Vec::new(),
            });
        }
        if let Some(listener) = &self.sam_udp {
            services.push(ServiceStatus {
                name: "SAM UDP".to_owned(),
                kind: "sam-udp".to_owned(),
                enabled: true,
                listen: listener
                    .socket
                    .local_addr()
                    .map(|address| address.to_string())
                    .unwrap_or_default(),
                local_destination: b32_destination(listener.local_destination).unwrap_or_default(),
                target: String::new(),
                acl: "local service".to_owned(),
                max_connections: 0,
                allowed_peers: Vec::new(),
            });
        }
        services.extend(self.collect_torrent_service_statuses());
        for spec in self.stopped_services.values() {
            let target = if let Some(destination) = spec.destination {
                let b32 = b32_destination(destination).unwrap_or_default();
                format!("{b32}:{}", spec.target_port)
            } else if let Some(target) = spec.local_target {
                target.to_string()
            } else {
                String::new()
            };
            services.push(ServiceStatus {
                name: spec.name.clone(),
                kind: spec.kind.clone(),
                enabled: false,
                listen: spec.listen.to_string(),
                local_destination: b32_destination(spec.local_destination).unwrap_or_default(),
                target,
                acl: spec.acl.clone(),
                max_connections: spec.max_connections,
                allowed_peers: acl_peer_strings(&spec.allowed_peers),
            });
        }
        services
    }

    fn collect_local_destination_statuses(&self) -> Vec<LocalDestinationStatus> {
        let local_entries: Vec<String> = self
            .address_book
            .local()
            .iter()
            .map(|(name, hash)| format!("{name}\t{}", hex_bytes(hash.as_bytes())))
            .collect();
        self.local_destinations
            .keys()
            .map(|hash| {
                let b32 = b32_destination(*hash).unwrap_or_default();
                let mut aliases: Vec<String> = local_entries
                    .iter()
                    .filter_map(|entry| {
                        let (name, encoded) = entry.split_once('\t')?;
                        (encoded == hex_bytes(hash.as_bytes())).then(|| name.to_owned())
                    })
                    .collect();
                if let Some(nickname) = self
                    .local_destinations
                    .get(hash)
                    .and_then(|local| local.nickname.as_deref())
                    && !aliases.iter().any(|alias| alias == nickname)
                {
                    aliases.insert(0, nickname.to_owned());
                }
                if !aliases.iter().any(|alias| alias == &b32) {
                    aliases.push(b32.clone());
                }
                let address = aliases.first().cloned().unwrap_or_else(|| b32.clone());
                let leasesets = if self.has_inbound_for(*hash) {
                    vec![LeaseSetStatus {
                        address: b32.clone(),
                        store_type: self.local_lease_set_type(*hash),
                        enc_type: 4,
                    }]
                } else {
                    Vec::new()
                };
                let streams = self
                    .streams
                    .values()
                    .filter(|stream| stream.destination == *hash)
                    .map(|stream| StreamStatus {
                        id: stream.connection.local_id,
                        destination: b32_destination(stream.remote).unwrap_or_default(),
                        sent: stream.sent_bytes,
                        received: stream.received_bytes,
                    })
                    .collect();
                LocalDestinationStatus {
                    address,
                    aliases,
                    transient: self
                        .local_destinations
                        .get(hash)
                        .is_some_and(|local| local.transient),
                    leasesets,
                    streams,
                }
            })
            .collect()
    }

    fn subscription_log(&mut self, level: &str, message: String) {
        let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
        if let Some(control) = self.control.as_mut() {
            control.push_log(now, level, "addressbook", message);
        }
    }

    fn start_addressbook_subscription(
        &mut self,
        url: String,
        now: Instant,
    ) -> Result<SubscriptionJob, LiveError> {
        let mut parsed = Url::default();
        if !parsed.parse(&url)
            || parsed.schema != "http"
            || !parsed.host.ends_with(".i2p")
            || !parsed.user.is_empty()
            || !parsed.pass.is_empty()
        {
            return Err(LiveError::Config);
        }
        let host = parsed.host.to_ascii_lowercase();
        let target = self
            .resolve_endpoint_destination(&host)
            .ok_or(LiveError::Address)?;
        let local_destination = self.ensure_local_destination()?;
        let path = if parsed.path.is_empty() {
            "/".to_owned()
        } else {
            parsed.path
        };
        let port = if parsed.port == 0 { 80 } else { parsed.port };
        Ok(SubscriptionJob {
            host,
            port,
            path,
            local_destination,
            target,
            stream_id: None,
            request_sent: false,
            buffer: Vec::new(),
            deadline: now + SUBSCRIPTION_TIMEOUT,
        })
    }

    fn cleanup_subscription_stream(&mut self, job: &mut SubscriptionJob) {
        if let Some(stream_id) = job.stream_id.take() {
            if self.stream_state(stream_id) == Some(StreamState::Established) {
                let _ = self.stream_close(stream_id);
            }
            self.remove_stream(stream_id);
        }
    }

    fn advance_addressbook_subscription(
        &mut self,
        job: &mut SubscriptionJob,
    ) -> Result<Option<Vec<u8>>, LiveError> {
        if job.stream_id.is_none() {
            if !self.remote_destinations.contains_key(&job.target) {
                let _ = self.lookup_leaseset(job.target);
                return Ok(None);
            }
            let stream_id = self.stream_connect(job.local_destination, job.target)?;
            job.stream_id = Some(stream_id);
        }
        let stream_id = job.stream_id.ok_or(LiveError::Config)?;
        let state = self.stream_state(stream_id).ok_or(LiveError::Config)?;
        if state == StreamState::Established && !job.request_sent {
            let host_header = if job.port == 80 {
                job.host.clone()
            } else {
                format!("{}:{}", job.host, job.port)
            };
            let request = format!(
                "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: ghosts-i2p\r\nAccept-Encoding: gzip\r\nX-Accept-Encoding: x-i2p-gzip, gzip\r\nConnection: close\r\n\r\n",
                job.path
            );
            self.stream_write(stream_id, request.as_bytes())?;
            job.request_sent = true;
        }
        if state != StreamState::Established && state != StreamState::Closed {
            return Ok(None);
        }
        let data = self.stream_read(stream_id)?;
        if !data.is_empty() {
            if job.buffer.len().saturating_add(data.len()) > MAX_SUBSCRIPTION_RESPONSE {
                return Err(LiveError::Oversized);
            }
            job.buffer.extend_from_slice(&data);
        }
        let closed = self.stream_state(stream_id) != Some(StreamState::Established);
        if (job.request_sent || !job.buffer.is_empty())
            && let Some(body) = subscription_response_body(&job.buffer, closed)?
        {
            return Ok(Some(body));
        }
        if closed {
            return Err(LiveError::Config);
        }
        Ok(None)
    }

    fn addressbook_subscription_tick(&mut self) {
        if self.addressbook_subscription_urls.is_empty() {
            return;
        }
        let now = Instant::now();
        if self.addressbook_subscription.is_none() {
            if !self.outbound_ready_for(None)
                || self.inbound_ready.is_empty()
                || now < self.addressbook_subscription_next_attempt
            {
                return;
            }
            let count = self.addressbook_subscription_urls.len();
            let mut started = false;
            for _ in 0..count {
                let index = self.addressbook_subscription_index % count;
                self.addressbook_subscription_index = (index + 1) % count;
                let url = self.addressbook_subscription_urls[index].clone();
                match self.start_addressbook_subscription(url.clone(), now) {
                    Ok(job) => {
                        self.addressbook_subscription = Some(job);
                        started = true;
                        break;
                    }
                    Err(error) => self.subscription_log(
                        "debug",
                        format!("addressbook subscription {url} could not start: {error:?}"),
                    ),
                }
            }
            if !started {
                self.addressbook_subscription_next_attempt = now + SUBSCRIPTION_RETRY;
                self.subscription_log(
                    "warn",
                    "addressbook subscription could not start; no configured URL resolved"
                        .to_owned(),
                );
                return;
            }
        }
        let Some(mut job) = self.addressbook_subscription.take() else {
            return;
        };
        if now >= job.deadline {
            self.cleanup_subscription_stream(&mut job);
            self.addressbook_subscription_next_attempt = now + SUBSCRIPTION_RETRY;
            self.subscription_log("warn", "addressbook subscription timed out".to_owned());
            return;
        }
        let host = job.host.clone();
        match self.advance_addressbook_subscription(&mut job) {
            Ok(Some(body)) => {
                let applied = if let Ok(text) = std::str::from_utf8(&body) {
                    self.address_book
                        .load_text(text, false)
                        .map_err(|_| LiveError::Config)
                } else {
                    Err(LiveError::Config)
                };
                let applied = match applied {
                    Ok(added) if self.config.persist_addressbook => {
                        if self.save_address_book().is_ok() {
                            Ok(added)
                        } else {
                            Err(LiveError::Config)
                        }
                    }
                    other => other,
                };
                self.cleanup_subscription_stream(&mut job);
                match applied {
                    Ok(added) => {
                        self.addressbook_subscription_next_attempt = now + SUBSCRIPTION_REFRESH;
                        if added > 0 {
                            self.subscription_log(
                                "info",
                                format!("addressbook subscription updated from {host}"),
                            );
                        }
                    }
                    Err(_) => {
                        self.addressbook_subscription_next_attempt = now + SUBSCRIPTION_RETRY;
                        self.subscription_log(
                            "warn",
                            format!("addressbook subscription rejected from {host}"),
                        );
                    }
                }
            }
            Ok(None) => {
                self.addressbook_subscription = Some(job);
            }
            Err(error) => {
                self.cleanup_subscription_stream(&mut job);
                self.addressbook_subscription_next_attempt = now + SUBSCRIPTION_RETRY;
                self.subscription_log(
                    "warn",
                    format!("addressbook subscription failed from {host}: {error:?}"),
                );
            }
        }
    }

    pub fn address_book_mut(&mut self) -> &mut AddressBook {
        &mut self.address_book
    }

    /// Persist the bounded local/subscription address book record.
    pub fn save_address_book(&mut self) -> Result<(), LiveError> {
        if !self.config.addressbook_enabled {
            return Ok(());
        }
        self.address_book
            .save(self.engine.data_dir_mut())
            .map_err(|_| LiveError::Config)
    }

    /// Whether explicit trusted-router/family routing restrictions are active.
    pub fn trust_restricted(&self) -> bool {
        self.config.trust_enabled
            && (!self.config.trust_routers.is_empty() || !self.trusted_families.is_empty())
    }

    fn is_trusted_peer(&self, peer: &RouterHash, family: Option<&str>) -> bool {
        if !self.trust_restricted() || self.config.trust_routers.contains(peer) {
            return true;
        }
        family.is_some_and(|family| self.trusted_families.contains(family))
            || self
                .family_members
                .get(peer)
                .is_some_and(|family| self.trusted_families.contains(family))
    }

    fn is_trusted_router(&self, peer: &RouterHash) -> bool {
        self.is_trusted_peer(peer, None)
    }

    /// Verified router-family membership of a stored/admitted peer.
    pub fn peer_family(&self, peer: &RouterHash) -> Option<&str> {
        self.family_members.get(peer).map(String::as_str)
    }

    pub fn family_certificate_count(&self) -> usize {
        self.family_certs.len()
    }

    fn remember_family_member(&mut self, peer: RouterHash, family: Option<String>) {
        match family {
            Some(family) => {
                if self.family_members.len() < 65_536 || self.family_members.contains_key(&peer) {
                    self.family_members.insert(peer, family);
                }
            }
            None => {
                self.family_members.remove(&peer);
            }
        }
    }

    /// Locally observed peer profile status from the bounded M24 history.
    pub fn peer_profile_status(
        &mut self,
        peer: RouterHash,
    ) -> Result<ghosts_i2p_netdb::profiles::Status, LiveError> {
        let mono = self.mono()?;
        self.engine
            .profiles
            .status(peer, mono)
            .map_err(|_| LiveError::Config)
    }

    fn inbound_leases_for(&self, destination: Hash32) -> Vec<(RouterHash, TunnelId)> {
        if let Some(pool) = self.destination_pools.get(&destination) {
            pool.inbound_leases()
                .map(|tunnel| (tunnel.gateway().router, tunnel.gateway().tunnel))
                .collect()
        } else {
            self.inbound_ready
                .values()
                .map(|tunnel| (tunnel.gateway().router, tunnel.gateway().tunnel))
                .collect()
        }
    }

    fn has_inbound_for(&self, destination: Hash32) -> bool {
        if let Some(pool) = self.destination_pools.get(&destination) {
            pool.has_usable_inbound()
        } else {
            !self.inbound_ready.is_empty()
        }
    }

    fn outbound_ready_for(&self, destination: Option<Hash32>) -> bool {
        match destination {
            Some(destination) if self.destination_pools.contains_key(&destination) => self
                .destination_pools
                .get(&destination)
                .is_some_and(|pool| pool.outbound.active() > 0),
            _ => self
                .outbound_pool
                .as_ref()
                .is_some_and(|pool| pool.active() > 0),
        }
    }

    fn inbound_lease_for(&self, destination: Option<Hash32>) -> Option<(RouterHash, TunnelId)> {
        if let Some(destination) = destination
            && let Some(pool) = self.destination_pools.get(&destination)
        {
            return pool.first_inbound_lease();
        }
        self.inbound_ready
            .values()
            .next()
            .map(|tunnel| (tunnel.gateway().router, tunnel.gateway().tunnel))
    }

    fn next_inbound_lease_for(
        &mut self,
        destination: Option<Hash32>,
    ) -> Option<(RouterHash, TunnelId)> {
        if let Some(destination) = destination
            && let Some(pool) = self.destination_pools.get_mut(&destination)
        {
            return pool.next_inbound_lease();
        }
        let count = self.inbound_ready.len();
        if count == 0 {
            return None;
        }
        let index = self.inbound_lease_cursor % count;
        self.inbound_lease_cursor = self.inbound_lease_cursor.wrapping_add(1);
        self.inbound_ready
            .values()
            .nth(index)
            .map(|tunnel| (tunnel.gateway().router, tunnel.gateway().tunnel))
    }

    fn local_lease_set_type(&self, destination: Hash32) -> u8 {
        self.stream_policies
            .get(&destination)
            .map_or(STANDARD, |options| options.lease_set_type)
    }

    fn local_lease_set_auth(&self, destination: Hash32) -> Result<AuthMethod, LiveError> {
        let Some(options) = self.stream_policies.get(&destination) else {
            return Ok(AuthMethod::None);
        };
        match options.lease_set_auth_type {
            0 => Ok(AuthMethod::None),
            1 => Ok(AuthMethod::Dh(
                options
                    .lease_set_client_dh
                    .iter()
                    .map(|entry| entry.key)
                    .collect(),
            )),
            2 => Ok(AuthMethod::Psk(
                options
                    .lease_set_client_psk
                    .iter()
                    .map(|entry| entry.key)
                    .collect(),
            )),
            _ => Err(LiveError::Config),
        }
    }

    fn local_leaseset_routing_key(
        &self,
        destination: Hash32,
        body: &[u8],
    ) -> Result<Hash32, LiveError> {
        if self.local_lease_set_type(destination) == ENCRYPTED {
            let set = EncryptedLeaseSet::parse(body)?;
            Ok(Hash32::from_bytes(set.store_hash()))
        } else {
            Ok(destination)
        }
    }

    /// Build a standard LeaseSet2 body, or an encrypted LeaseSet2 outer body
    /// for `i2cp.leaseSetType=5`, from current established inbound tunnel
    /// leases. `dontPublishLeaseSet` emits an unpublished inner LeaseSet.
    pub fn build_local_leaseset(&self, destination: Hash32) -> Result<Vec<u8>, LiveError> {
        let local = self
            .local_destinations
            .get(&destination)
            .ok_or(LiveError::NotConfigured)?;
        let wall = self.wall()?;
        let now = Timestamp::from_millis((wall.millis() / 1000) * 1000);
        let last = self.leaseset_published.get(&destination).copied();
        let must_advance = self.leaseset_withdrawn.contains(&destination)
            || last.is_some_and(|published| published > now);
        let published = if must_advance {
            last.map(|published| Timestamp::from_millis(published.millis().saturating_add(1000)))
                .filter(|next| *next > now)
                .unwrap_or(now)
        } else {
            now
        };
        let end = Timestamp::from_millis(published.millis().saturating_add(300_000));
        let leases: Vec<Lease> = self
            .inbound_leases_for(destination)
            .into_iter()
            .take(usize::from(ghosts_i2p_protocol::lease_set::MAX_LEASES))
            .map(|(gateway, tunnel)| Lease {
                gateway,
                tunnel,
                expires: end,
            })
            .collect();
        let publication = if self
            .stream_policies
            .get(&destination)
            .and_then(|options| options.dont_publish_lease_set)
            == Some(true)
        {
            LeasePublication::Unpublished
        } else {
            LeasePublication::Public
        };
        let inner = build_standard(
            &local.keys,
            &local.encryption,
            published,
            publication,
            &leases,
        )?;
        if self.local_lease_set_type(destination) == ENCRYPTED {
            let auth = self.local_lease_set_auth(destination)?;
            build_encrypted(&local.keys, STANDARD, &inner, published, &auth).map_err(Into::into)
        } else {
            Ok(inner)
        }
    }

    fn mark_local_leaseset_published(&mut self, destination: Hash32, body: &[u8]) {
        let published = if self.local_lease_set_type(destination) == ENCRYPTED {
            EncryptedLeaseSet::parse(body)
                .ok()
                .map(|set| set.published())
        } else {
            LeaseSet::parse(STANDARD, body)
                .ok()
                .and_then(|set| set.published())
        };
        if let Some(published) = published {
            self.leaseset_published.insert(destination, published);
        }
    }

    fn build_withdrawal_leaseset(
        &self,
        destination: Hash32,
        wall: Timestamp,
    ) -> Result<Vec<u8>, LiveError> {
        let local = self
            .local_destinations
            .get(&destination)
            .ok_or(LiveError::NotConfigured)?;
        let now = Timestamp::from_millis((wall.millis() / 1000) * 1000);
        let published = self
            .leaseset_published
            .get(&destination)
            .map(|last| Timestamp::from_millis(last.millis().saturating_add(1000)))
            .filter(|next| *next > now)
            .unwrap_or(now);
        let inner = build_standard(
            &local.keys,
            &local.encryption,
            published,
            LeasePublication::Public,
            &[],
        )?;
        if self.local_lease_set_type(destination) == ENCRYPTED {
            let auth = self.local_lease_set_auth(destination)?;
            build_encrypted(&local.keys, STANDARD, &inner, published, &auth).map_err(Into::into)
        } else {
            Ok(inner)
        }
    }

    /// Public Ed25519 destination key prepared for b33/blinded LeaseSet store
    /// hash derivation. The per-client-auth flag follows `leaseSetAuthType`.
    pub fn local_destination_blinding_key(
        &self,
        destination: Hash32,
    ) -> Result<BlindedPublicKey, LiveError> {
        let local = self
            .local_destinations
            .get(&destination)
            .ok_or(LiveError::NotConfigured)?;
        let identity = local.keys.identity();
        let public: [u8; 32] = identity
            .signing_public_key()
            .map_err(|_| LiveError::Config)?
            .as_slice()
            .try_into()
            .map_err(|_| LiveError::Config)?;
        let client_auth = self
            .stream_policies
            .get(&destination)
            .is_some_and(|options| options.lease_set_auth_type != 0);
        BlindedPublicKey::new(public, identity.signing_key_type().as_u16(), client_auth)
            .map_err(|_| LiveError::Config)
    }

    pub fn local_destination_nickname(&self, destination: Hash32) -> Option<String> {
        self.local_destinations
            .get(&destination)
            .and_then(|local| local.nickname.clone())
    }

    pub fn remote_leaseset_ready(&self, destination: Hash32) -> bool {
        self.remote_destinations.contains_key(&destination)
    }

    pub fn encrypted_leaseset_cached(&self, store_key: Hash32) -> bool {
        self.floodfill.has_lease_kind(store_key, ENCRYPTED)
    }

    pub fn get_leaseset(&mut self, destination: Hash32) -> Result<Option<Vec<u8>>, LiveError> {
        let wall = self.wall()?;
        Ok(self.engine.get_lease_set(destination, wall)?)
    }

    fn remember_remote_leaseset(&mut self, raw: &[u8], wall: Timestamp) {
        let Ok(set) = LeaseSet::parse(STANDARD, raw) else {
            return;
        };
        let Some(key) = set
            .encryption_keys()
            .iter()
            .find(|key| key.kind == CryptoKeyType::EciesX25519Aead)
        else {
            return;
        };
        let Ok(key): Result<[u8; 32], _> = key.bytes.try_into() else {
            return;
        };
        let leases: Vec<(RouterHash, TunnelId, Timestamp)> = set
            .leases()
            .iter()
            .filter(|lease| lease.expires > wall)
            .map(|lease| (lease.gateway, lease.tunnel, lease.expires))
            .collect();
        let hash = Hash32::from_bytes(*set.identity().ident_hash().as_bytes());
        let identity = set.identity().to_bytes();
        if !self.remote_destinations.contains_key(&hash)
            && self.remote_destinations.len() >= MAX_REMOTE_DESTINATIONS
        {
            self.remote_destinations
                .retain(|_, info| info.leases.iter().any(|(_, _, expires)| *expires > wall));
            self.remote_lease_cursor
                .retain(|hash, _| self.remote_destinations.contains_key(hash));
            if self.remote_destinations.len() >= MAX_REMOTE_DESTINATIONS {
                return;
            }
        }
        self.remote_destinations.insert(
            hash,
            RemoteLeaseInfo {
                key,
                leases,
                identity,
            },
        );
    }

    pub fn take_destination_received(&mut self) -> Vec<DestinationReceived> {
        std::mem::take(&mut self.destination_received)
    }

    pub fn destination_session_ready(
        &self,
        local_destination: Hash32,
        remote_destination: Hash32,
    ) -> bool {
        self.destination_sessions
            .contains_key(&(local_destination, remote_destination))
    }

    fn allocate_session(&mut self) -> Result<SessionId, LiveError> {
        let id = self.next_session;
        self.next_session = self.next_session.checked_add(1).ok_or(LiveError::Config)?;
        SessionId::new(id).ok_or(LiveError::Config)
    }

    fn allocate_stream_id(&mut self) -> Result<u32, LiveError> {
        for _ in 0..64 {
            let id = u32::from_be_bytes(
                ghosts_i2p_crypto::modern::rng::random_array::<4>()
                    .map_err(|_| LiveError::Entropy)?,
            );
            if id != 0 && !self.streams.contains_key(&id) {
                return Ok(id);
            }
        }
        Err(LiveError::Capacity)
    }

    fn remove_stream(&mut self, id: u32) -> Option<LiveStream> {
        let stream = self.streams.remove(&id)?;
        self.stream_index.remove(&(
            stream.destination,
            stream.remote,
            stream.connection.local_id,
        ));
        Some(stream)
    }

    /// Drain live stream connection IDs created by incoming SYNs.
    pub fn take_stream_accepted(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.stream_accepted)
    }

    /// Drain received streaming echo pongs as `(local, remote, ping_stream_id)`.
    pub fn take_stream_pongs(&mut self) -> Vec<(Hash32, Hash32, u32)> {
        std::mem::take(&mut self.stream_pongs)
    }

    pub fn stream_peer(&self, id: u32) -> Option<(Hash32, Hash32)> {
        let stream = self.streams.get(&id)?;
        Some((stream.destination, stream.remote))
    }

    pub fn stream_state(&self, id: u32) -> Option<StreamState> {
        Some(self.streams.get(&id)?.connection.state)
    }

    pub fn stream_read(&mut self, id: u32) -> Result<Vec<u8>, LiveError> {
        let stream = self.streams.get_mut(&id).ok_or(LiveError::NotConfigured)?;
        let now = Instant::now();
        stream.last_activity = now;
        stream.inbound_budget = refill_stream_budget(
            stream.inbound_budget,
            now.duration_since(stream.inbound_updated),
            stream.inbound_limit,
        );
        stream.inbound_updated = now;
        let take = usize::try_from(stream.inbound_budget)
            .unwrap_or(usize::MAX)
            .min(stream.inbound.len());
        let data: Vec<u8> = stream.inbound.drain(..take).collect();
        stream.inbound_budget = stream.inbound_budget.saturating_sub(data.len() as u64);
        stream.received_bytes = stream.received_bytes.saturating_add(data.len() as u64);
        Ok(data)
    }

    /// Preserve validated per-service destination streaming policy for streams
    /// using this local destination. Existing isolated tunnel pools are
    /// reconfigured; use `set_destination_policy` to create a dedicated pool.
    pub fn set_stream_policy(&mut self, local_destination: Hash32, options: DestinationOptions) {
        let nickname = options
            .inbound_nickname
            .clone()
            .or_else(|| options.outbound_nickname.clone());
        if let Some(nickname) = nickname
            && let Some(local) = self.local_destinations.get_mut(&local_destination)
        {
            local.nickname = Some(nickname);
        }
        if let Some(pool) = self.destination_pools.get_mut(&local_destination) {
            let _ = pool.reconfigure(options.clone());
        }
        self.stream_policies.insert(local_destination, options);
    }

    /// Configure a dedicated tunnel pool for a local destination/service. This
    /// isolates its hop, quantity, variance, latency and peer policy from the
    /// exploratory router pool and from every other destination.
    pub fn set_destination_policy(
        &mut self,
        local_destination: Hash32,
        options: DestinationOptions,
    ) -> Result<(), LiveError> {
        if !self.local_destinations.contains_key(&local_destination) {
            return Err(LiveError::NotConfigured);
        }
        options
            .require_runtime_support()
            .map_err(|_| LiveError::Config)?;
        let router = self.identity();
        self.set_stream_policy(local_destination, options.clone());
        if let Some(pool) = self.destination_pools.get_mut(&local_destination) {
            pool.reconfigure(options)?;
        } else {
            let pool = DestinationTunnelPool::new(router, options)?;
            self.destination_pools.insert(local_destination, pool);
        }
        Ok(())
    }

    /// Apply `i2cp.closeIdleTime` and `i2cp.newDestOnResume` to a destination.
    /// Zero idle time disables idle tunnel shutdown.
    pub fn configure_destination_idle(
        &mut self,
        local_destination: Hash32,
        close_idle_ms: u64,
        new_dest_on_resume: bool,
    ) -> Result<(), LiveError> {
        if close_idle_ms > 86_400_000 || (new_dest_on_resume && close_idle_ms == 0) {
            return Err(LiveError::Config);
        }
        if !self.local_destinations.contains_key(&local_destination) {
            return Err(LiveError::NotConfigured);
        }
        if !self.destination_pools.contains_key(&local_destination) {
            let options = self
                .stream_policies
                .get(&local_destination)
                .cloned()
                .unwrap_or_else(|| DestinationOptions::defaults(false));
            self.set_destination_policy(local_destination, options)?;
        }
        if let Some(pool) = self.destination_pools.get_mut(&local_destination) {
            pool.close_idle = (close_idle_ms != 0).then(|| Duration::from_millis(close_idle_ms));
            pool.new_dest_on_resume = new_dest_on_resume;
            pool.idle = false;
            pool.last_activity = Instant::now();
        }
        Ok(())
    }

    fn rotate_local_destination(&mut self, old: Hash32) -> Result<Hash32, LiveError> {
        let Some(old_local) = self.local_destinations.get(&old) else {
            return Err(LiveError::NotConfigured);
        };
        let transient = old_local.transient;
        let nickname = old_local.nickname.clone();
        let keys = PrivateKeys::generate(KeyRole::Destination).map_err(|_| LiveError::Entropy)?;
        let encryption = X25519Private::generate().map_err(|_| LiveError::Entropy)?;
        let hash = Hash32::from_bytes(*keys.identity().ident_hash().as_bytes());
        if self.local_destinations.contains_key(&hash) {
            return Err(LiveError::Config);
        }
        let listener = Listener::new(X25519Private::from_bytes(&encryption.to_bytes()));
        self.local_destinations.insert(
            hash,
            LocalDestination {
                keys,
                encryption,
                listener,
                sessions: Table::default(),
                nickname,
                transient,
            },
        );
        let Some(removed) = self.local_destinations.remove(&old) else {
            return Err(LiveError::NotConfigured);
        };
        if !transient && self.save_local_destinations().is_err() {
            self.local_destinations.remove(&hash);
            self.local_destinations.insert(old, removed);
            return Err(LiveError::Config);
        }
        if let Some(options) = self.stream_policies.remove(&old) {
            self.stream_policies.insert(hash, options);
        }
        if let Some(mut pool) = self.destination_pools.remove(&old) {
            pool.outbound.shutdown();
            pool.inbound_pending.clear();
            pool.inbound_ready.clear();
            pool.inbound_next_attempt = Instant::now();
            pool.inbound_lease_cursor = 0;
            let router = self.identity();
            let replacement = Pool::new_configured(
                router,
                usize::from(pool.options.outbound.quantity),
                usize::from(pool.options.outbound.length),
                pool.options.outbound.variance,
                pool.options.min_latency_ms,
                pool.options.max_latency_ms,
            )?;
            pool.outbound = replacement;
            pool.idle = false;
            pool.last_activity = Instant::now();
            self.destination_pools.insert(hash, pool);
        }
        if let Some(published) = self.leaseset_published.remove(&old) {
            self.leaseset_published.insert(hash, published);
        }
        self.leaseset_withdrawn.remove(&old);
        self.destination_replies
            .retain(|(local, _), _| *local != old);
        self.destination_handshake_payloads
            .retain(|(local, _, _, _), _| *local != old);
        self.stream_admissions.remove(&old);
        for listener in [
            self.socks_listener.as_mut(),
            self.http_listener.as_mut(),
            self.sam_listener.as_mut(),
            self.i2cp_listener.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            if listener.local_destination == old {
                listener.local_destination = hash;
            }
        }
        for forward in self.tcp_forwards.values_mut() {
            if forward.local_destination == old {
                forward.local_destination = hash;
            }
        }
        for listener in self.udp_listeners.values_mut() {
            if listener.local_destination == old {
                listener.local_destination = hash;
            }
        }
        if let Some(listener) = self.sam_udp.as_mut()
            && listener.local_destination == old
        {
            listener.local_destination = hash;
        }
        for service in self.stopped_services.values_mut() {
            if service.local_destination == old {
                service.local_destination = hash;
            }
        }
        if let Some(job) = self.addressbook_subscription.as_mut()
            && job.local_destination == old
        {
            job.local_destination = hash;
        }
        self.rewrite_client_destination_references(old, hash);
        let old_streams: Vec<u32> = self
            .streams
            .values()
            .filter(|stream| stream.destination == old)
            .map(|stream| stream.connection.local_id)
            .collect();
        for id in old_streams {
            self.remove_stream(id);
        }
        self.destination_sessions
            .retain(|(local, _), _| *local != old);
        self.destination_session_runtime
            .retain(|(local, _), _| *local != old);
        self.destination_pending.remove(&old);
        Ok(hash)
    }

    /// Record service/destination activity and resume an idling destination.
    /// When `newDestOnResume` is set, the destination key is rotated and all
    /// service/forwarder/connection bindings are migrated to the new identity.
    pub fn note_destination_activity(&mut self, destination: Hash32) -> Hash32 {
        let Some(pool) = self.destination_pools.get(&destination) else {
            return destination;
        };
        if pool.close_idle.is_none() {
            return destination;
        }
        let was_idle = pool.idle;
        let rotate = was_idle && pool.new_dest_on_resume;
        if rotate {
            match self.rotate_local_destination(destination) {
                Ok(new) => {
                    if let Some(pool) = self.destination_pools.get_mut(&new) {
                        pool.idle = false;
                        pool.last_activity = Instant::now();
                    }
                    return new;
                }
                Err(_) => {
                    if let Some(pool) = self.destination_pools.get_mut(&destination) {
                        pool.idle = false;
                        pool.last_activity = Instant::now();
                    }
                    return destination;
                }
            }
        }
        if let Some(pool) = self.destination_pools.get_mut(&destination) {
            pool.idle = false;
            pool.last_activity = Instant::now();
        }
        destination
    }

    pub fn destination_tunnel_idle(&self, destination: Hash32) -> bool {
        self.destination_pools
            .get(&destination)
            .is_some_and(|pool| pool.idle)
    }

    pub fn destination_tunnel_active(&self, destination: Hash32) -> usize {
        self.destination_pools
            .get(&destination)
            .map_or(0, |pool| pool.outbound.active())
    }

    pub fn destination_tunnel_pending(&self, destination: Hash32) -> usize {
        self.destination_pools
            .get(&destination)
            .map_or(0, |pool| pool.outbound.pending())
    }

    pub fn destination_inbound_tunnel_count(&self, destination: Hash32) -> usize {
        self.destination_pools
            .get(&destination)
            .map_or(0, |pool| pool.inbound_ready.len())
    }

    pub fn destination_inbound_lease(&self, destination: Hash32) -> Option<(RouterHash, TunnelId)> {
        self.destination_pools
            .get(&destination)
            .and_then(DestinationTunnelPool::first_inbound_lease)
    }

    pub fn resolve_local_destination_nickname(&self, nickname: &str) -> Option<Hash32> {
        self.local_destinations.iter().find_map(|(hash, local)| {
            local
                .nickname
                .as_deref()
                .is_some_and(|name| name == nickname)
                .then_some(*hash)
        })
    }

    fn destination_idle_tick(&mut self) {
        let now = Instant::now();
        let keys: Vec<Hash32> = self.destination_pools.keys().copied().collect();
        for key in keys {
            let has_streams = self
                .streams
                .values()
                .any(|stream| stream.destination == key);
            let has_clients = self.client_connection_uses_destination(key);
            let Some(pool) = self.destination_pools.get_mut(&key) else {
                continue;
            };
            if pool.idle || has_streams || has_clients {
                continue;
            }
            if let Some(close_idle) = pool.close_idle
                && now.duration_since(pool.last_activity) >= close_idle
            {
                pool.idle = true;
            }
        }
    }

    fn active_tunnel_policy(&self, inbound: bool) -> Result<PathPolicy, ()> {
        let mut active: Option<&DestinationOptions> = None;
        for options in self.stream_policies.values() {
            let configured = !options.explicit_peers.is_empty()
                || !options.trusted_routers.is_empty()
                || options.inbound_random_key.is_some()
                || options.outbound_random_key.is_some();
            if !configured {
                continue;
            }
            if let Some(previous) = active {
                if previous.explicit_peers != options.explicit_peers
                    || previous.trusted_routers != options.trusted_routers
                    || previous.inbound_random_key != options.inbound_random_key
                    || previous.outbound_random_key != options.outbound_random_key
                {
                    return Err(());
                }
            } else {
                active = Some(options);
            }
        }
        Ok(match active {
            Some(options) => PathPolicy {
                explicit_peers: options.explicit_peers.clone(),
                trusted_routers: options.trusted_routers.clone(),
                ordering_key: if inbound {
                    options.inbound_random_key
                } else {
                    options.outbound_random_key
                },
            },
            None => PathPolicy::default(),
        })
    }

    fn ratchet_receive_window(&self, destination: Hash32) -> usize {
        self.stream_policies
            .get(&destination)
            .map(|options| {
                if options.ratchet_inbound_tags == 0 {
                    DEFAULT_RECEIVE_WINDOW
                } else {
                    usize::from(options.ratchet_inbound_tags)
                }
            })
            .unwrap_or(DEFAULT_RECEIVE_WINDOW)
    }

    /// Open a streaming connection through an established encrypted destination
    /// session (starting a ratchet handshake carrying the SYN if needed).
    pub fn stream_connect(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
    ) -> Result<u32, LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        if !self.local_destinations.contains_key(&local_destination)
            || !self.remote_destinations.contains_key(&remote_destination)
        {
            return Err(LiveError::NotConfigured);
        }
        let max_streams = self.stream_policies.get(&local_destination).map_or(
            usize::from(DestinationOptions::defaults(false).max_concurrent_streams),
            |options| usize::from(options.max_concurrent_streams),
        );
        if self
            .streams
            .values()
            .filter(|stream| stream.destination == local_destination)
            .count()
            >= max_streams
        {
            return Err(LiveError::Capacity);
        }
        let id = self.allocate_stream_id()?;
        let options = self.stream_policies.get(&local_destination).cloned();
        let mut connection = new_stream_connection(id, options.as_ref());
        let mut syn = connection.connect()?;
        syn.flags |= FLAG_FROM_INCLUDED | FLAG_MAX_PACKET_SIZE;
        syn.options = self
            .local_destinations
            .get(&local_destination)
            .ok_or(LiveError::NotConfigured)?
            .keys
            .identity()
            .to_bytes();
        syn.options
            .extend_from_slice(&(STREAM_MTU as u16).to_be_bytes());
        let wire = encode_data_message(
            0,
            0,
            PROTOCOL_STREAMING,
            &syn.encode(STREAM_MAX_PACKET_SIZE)?,
        )?;
        let now = Instant::now();
        let outbound_limit = options
            .as_ref()
            .map_or(1_730_000_000, |o| o.max_outbound_speed);
        let inbound_limit = options
            .as_ref()
            .map_or(1_730_000_000, |o| o.max_inbound_speed);
        let stream = LiveStream {
            destination: local_destination,
            remote: remote_destination,
            incoming: false,
            connection,
            inbound: Vec::new(),
            pending_write: Vec::new(),
            sent_bytes: 0,
            received_bytes: 0,
            outbound_limit,
            inbound_limit,
            outbound_budget: u64::from(outbound_limit),
            inbound_budget: u64::from(inbound_limit),
            outbound_updated: now,
            inbound_updated: now,
            last_activity: now,
            last_send: now,
        };
        self.streams.insert(id, stream);
        self.stream_index
            .insert((local_destination, remote_destination, id), id);
        let wall = self.wall()?;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let message = Message::new(Kind::Data, Self::random_message_id()?, expires, &wire)?;
        let result = if self
            .destination_sessions
            .contains_key(&(local_destination, remote_destination))
        {
            self.send_destination_message(local_destination, remote_destination, &message)
        } else {
            self.start_destination_message(local_destination, remote_destination, &message)
        };
        if let Err(error) = result {
            self.remove_stream(id);
            return Err(error);
        }
        Ok(id)
    }

    /// Buffer application bytes and transmit as many streaming packets as the
    /// sender window permits.
    pub fn stream_write(&mut self, id: u32, data: &[u8]) -> Result<usize, LiveError> {
        const MAX_STREAM_BUFFER: usize = 1 << 20;
        {
            let stream = self.streams.get_mut(&id).ok_or(LiveError::NotConfigured)?;
            if stream.connection.state == StreamState::Closed {
                return Err(StreamError::Closed.into());
            }
            if stream.pending_write.len().saturating_add(data.len()) > MAX_STREAM_BUFFER {
                return Err(LiveError::Capacity);
            }
            stream.pending_write.extend_from_slice(data);
            stream.sent_bytes = stream.sent_bytes.saturating_add(data.len() as u64);
            stream.last_activity = Instant::now();
        }
        self.flush_stream_write(id)?;
        Ok(data.len())
    }

    fn flush_stream_write(&mut self, id: u32) -> Result<(), LiveError> {
        loop {
            let next = {
                let Some(stream) = self.streams.get_mut(&id) else {
                    return Ok(());
                };
                if stream.connection.state != StreamState::Established
                    || stream.pending_write.is_empty()
                    || stream.connection.unacked() >= stream.connection.window as usize
                    || !self
                        .destination_sessions
                        .contains_key(&(stream.destination, stream.remote))
                {
                    return Ok(());
                }
                let now = Instant::now();
                stream.outbound_budget = refill_stream_budget(
                    stream.outbound_budget,
                    now.duration_since(stream.outbound_updated),
                    stream.outbound_limit,
                );
                stream.outbound_updated = now;
                if stream.outbound_budget == 0 {
                    return Ok(());
                }
                let allowed = usize::try_from(stream.outbound_budget).unwrap_or(usize::MAX);
                let n = (STREAM_MTU - 22)
                    .min(stream.pending_write.len())
                    .min(allowed);
                if n == 0 {
                    return Ok(());
                }
                let chunk: Vec<u8> = stream.pending_write.drain(..n).collect();
                let mut packets = stream.connection.write(&chunk)?;
                if packets.is_empty() {
                    return Ok(());
                }
                stream.outbound_budget = stream.outbound_budget.saturating_sub(chunk.len() as u64);
                let packet = packets.remove(0);
                stream.last_send = now;
                stream.last_activity = now;
                (stream.destination, stream.remote, packet)
            };
            self.send_stream_packet(next.0, next.1, &next.2)?;
        }
    }

    fn send_stream_packet(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        packet: &StreamPacket,
    ) -> Result<(), LiveError> {
        let wire = encode_data_message(
            0,
            0,
            PROTOCOL_STREAMING,
            &packet.encode(STREAM_MAX_PACKET_SIZE)?,
        )?;
        let wall = self.wall()?;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let message = Message::new(Kind::Data, Self::random_message_id()?, expires, &wire)?;
        self.send_destination_message(local_destination, remote_destination, &message)
    }

    /// Send a streaming CLOSE packet and mark the connection closed.
    pub fn stream_close(&mut self, id: u32) -> Result<(), LiveError> {
        let (local, remote, packet) = {
            let stream = self.streams.get_mut(&id).ok_or(LiveError::NotConfigured)?;
            let packet = stream.connection.close()?;
            stream.last_activity = Instant::now();
            (stream.destination, stream.remote, packet)
        };
        if self.destination_sessions.contains_key(&(local, remote)) {
            self.send_stream_packet(local, remote, &packet)?;
        }
        Ok(())
    }

    /// Send a streaming RESET packet and discard queued writes.
    pub fn stream_reset(&mut self, id: u32) -> Result<(), LiveError> {
        let (local, remote, packet) = {
            let stream = self.streams.get_mut(&id).ok_or(LiveError::NotConfigured)?;
            stream.pending_write.clear();
            let packet = stream.connection.reset();
            stream.last_activity = Instant::now();
            (stream.destination, stream.remote, packet)
        };
        if self.destination_sessions.contains_key(&(local, remote)) {
            self.send_stream_packet(local, remote, &packet)?;
        }
        Ok(())
    }

    fn stream_max_concurrent(&self, destination: Hash32) -> usize {
        self.stream_policies.get(&destination).map_or(
            usize::from(DestinationOptions::defaults(false).max_concurrent_streams),
            |options| usize::from(options.max_concurrent_streams),
        )
    }

    fn incoming_stream_allowed(&mut self, destination: Hash32) -> bool {
        let limit = self
            .stream_policies
            .get(&destination)
            .map_or(0, |options| options.max_connections_per_minute as usize);
        if limit == 0 {
            return true;
        }
        let now = Instant::now();
        let history = self.stream_admissions.entry(destination).or_default();
        history.retain(|accepted| now.duration_since(*accepted) < Duration::from_secs(60));
        if history.len() >= limit {
            false
        } else {
            history.push(now);
            true
        }
    }

    fn duplicate_incoming_stream(
        &self,
        destination: Hash32,
        remote: Hash32,
        peer_stream: u32,
    ) -> Option<(u32, StreamPacket)> {
        self.streams.iter().find_map(|(id, stream)| {
            (stream.incoming
                && stream.destination == destination
                && stream.remote == remote
                && stream.connection.remote_id == peer_stream)
                .then(|| stream.connection.syn_ack().map(|reply| (*id, reply)))
                .flatten()
        })
    }

    /// Accept an incoming initial SYN and build its SYN-ACK without sending it;
    /// the caller places the encoded SYN-ACK in the ratchet NSR reply clove.
    /// Returns `(stream_id, reply, newly_created)`; duplicate SYNs reuse the
    /// existing stream and re-emit its original SYN-ACK instead of allocating
    /// another stream.
    fn accept_stream_syn(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        payload: &[u8],
    ) -> Result<Option<(u32, StreamPacket, bool)>, LiveError> {
        let Ok(packet) = StreamPacket::decode(payload) else {
            return Ok(None);
        };
        if packet.flags & FLAG_SYN == 0 || packet.send_stream != 0 || packet.receive_stream == 0 {
            return Ok(None);
        }
        if let Some((stream_id, reply)) = self.duplicate_incoming_stream(
            local_destination,
            remote_destination,
            packet.receive_stream,
        ) {
            return Ok(Some((stream_id, reply, false)));
        }
        if self
            .streams
            .values()
            .filter(|stream| stream.destination == local_destination)
            .count()
            >= self.stream_max_concurrent(local_destination)
            || !self.incoming_stream_allowed(local_destination)
        {
            return Ok(None);
        }
        let id = self.allocate_stream_id()?;
        let options = self.stream_policies.get(&local_destination).cloned();
        let mut connection = new_stream_connection(id, options.as_ref());
        let (data, reply) = connection.receive(packet)?;
        let Some(reply) = reply else {
            return Err(LiveError::Config);
        };
        let now = Instant::now();
        let outbound_limit = options
            .as_ref()
            .map_or(1_730_000_000, |o| o.max_outbound_speed);
        let inbound_limit = options
            .as_ref()
            .map_or(1_730_000_000, |o| o.max_inbound_speed);
        let stream = LiveStream {
            destination: local_destination,
            remote: remote_destination,
            incoming: true,
            connection,
            inbound: data,
            pending_write: Vec::new(),
            sent_bytes: 0,
            received_bytes: 0,
            outbound_limit,
            inbound_limit,
            outbound_budget: u64::from(outbound_limit),
            inbound_budget: u64::from(inbound_limit),
            outbound_updated: now,
            inbound_updated: now,
            last_activity: now,
            last_send: now,
        };
        self.streams.insert(id, stream);
        self.stream_index
            .insert((local_destination, remote_destination, id), id);
        if self.stream_accepted.len() >= 2048 {
            self.stream_accepted.remove(0);
        }
        self.stream_accepted.push(id);
        Ok(Some((id, reply, true)))
    }

    fn handle_incoming_stream_packet(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        payload: &[u8],
    ) -> Result<bool, LiveError> {
        let Ok(packet) = StreamPacket::decode(payload) else {
            return Ok(true);
        };
        if packet.flags & FLAG_SYN != 0
            && packet.send_stream == 0
            && packet.seqn == 0
            && let Some((_, reply)) = self.duplicate_incoming_stream(
                local_destination,
                remote_destination,
                packet.receive_stream,
            )
        {
            self.send_stream_packet(local_destination, remote_destination, &reply)?;
            return Ok(true);
        }
        let id = self
            .stream_index
            .get(&(local_destination, remote_destination, packet.send_stream))
            .copied();
        if let Some(id) = id {
            let Some(mut stream) = self.remove_stream(id) else {
                return Ok(true);
            };
            match stream.connection.receive(packet) {
                Ok((data, reply)) => {
                    let overflow = !data.is_empty()
                        && stream.inbound.len().saturating_add(data.len())
                            > MAX_INBOUND_STREAM_BUFFER;
                    if overflow {
                        let reset = stream.connection.reset();
                        stream.pending_write.clear();
                        stream.last_activity = Instant::now();
                        let key = (
                            stream.destination,
                            stream.remote,
                            stream.connection.local_id,
                        );
                        self.streams.insert(id, stream);
                        self.stream_index.insert(key, id);
                        let _ =
                            self.send_stream_packet(local_destination, remote_destination, &reset);
                        return Ok(true);
                    }
                    if !data.is_empty() {
                        stream.inbound.extend_from_slice(&data);
                    }
                    stream.last_activity = Instant::now();
                    let state = stream.connection.state;
                    let key = (
                        stream.destination,
                        stream.remote,
                        stream.connection.local_id,
                    );
                    self.streams.insert(id, stream);
                    self.stream_index.insert(key, id);
                    if let Some(reply) = reply {
                        self.send_stream_packet(local_destination, remote_destination, &reply)?;
                    }
                    if state == StreamState::Established {
                        self.flush_stream_write(id)?;
                    }
                    Ok(true)
                }
                Err(_) => {
                    stream.connection.state = StreamState::Closed;
                    stream.last_activity = Instant::now();
                    let key = (
                        stream.destination,
                        stream.remote,
                        stream.connection.local_id,
                    );
                    self.streams.insert(id, stream);
                    self.stream_index.insert(key, id);
                    Ok(true)
                }
            }
        } else if packet.flags & FLAG_ECHO != 0 {
            if packet.send_stream != 0
                && self
                    .stream_policies
                    .get(&local_destination)
                    .is_some_and(|options| options.answer_pings)
            {
                let pong = StreamPacket {
                    send_stream: 0,
                    receive_stream: packet.send_stream,
                    seqn: 0,
                    ack_through: 0,
                    nacks: Vec::new(),
                    resend_delay: 0,
                    flags: FLAG_ECHO,
                    options: Vec::new(),
                    payload: packet.payload,
                };
                self.send_stream_packet(local_destination, remote_destination, &pong)?;
            } else if packet.send_stream == 0 && packet.receive_stream != 0 {
                if self.stream_pongs.len() >= 1024 {
                    self.stream_pongs.remove(0);
                }
                self.stream_pongs.push((
                    local_destination,
                    remote_destination,
                    packet.receive_stream,
                ));
            }
            Ok(true)
        } else if let Some((_, reply, _)) =
            self.accept_stream_syn(local_destination, remote_destination, payload)?
        {
            self.send_stream_packet(local_destination, remote_destination, &reply)?;
            Ok(true)
        } else {
            Ok(true)
        }
    }

    fn deliver_destination_events(
        &mut self,
        events: Vec<DestinationReceived>,
    ) -> Result<(), LiveError> {
        for event in events {
            if event.kind == Kind::Data {
                let gzip_envelope = event.payload.len() >= 6
                    && event.payload[4] == 0x1f
                    && event.payload[5] == 0x8b;
                match decode_data_message(&event.payload, MAX_DATAGRAM_SIZE) {
                    Ok(data) => {
                        match data.protocol {
                            PROTOCOL_STREAMING => {
                                let handled = self.handle_incoming_stream_packet(
                                    event.destination,
                                    event.remote,
                                    &data.payload,
                                )?;
                                if handled {
                                    continue;
                                }
                            }
                            PROTOCOL_DATAGRAM | PROTOCOL_DATAGRAM2 | PROTOCOL_DATAGRAM3
                            | PROTOCOL_RAW => {
                                let handled = self.handle_incoming_data_message(
                                    event.destination,
                                    event.remote,
                                    &data,
                                )?;
                                if handled {
                                    continue;
                                }
                            }
                            _ => {}
                        }
                        self.destination_received.push(event);
                        continue;
                    }
                    Err(_) if gzip_envelope => continue,
                    Err(_) => {}
                }
                if self.deliver_i2cp_payload(event.destination, &event.payload)? {
                    continue;
                }
            }
            self.destination_received.push(event);
        }
        Ok(())
    }

    fn stream_tick(&mut self) -> Result<(), LiveError> {
        let now = Instant::now();
        self.stream_admissions.retain(|_, history| {
            history.retain(|accepted| now.duration_since(*accepted) < Duration::from_secs(60));
            !history.is_empty()
        });
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        for id in ids {
            let expired = self.streams.get(&id).and_then(|stream| {
                let timeout = match stream.connection.state {
                    StreamState::Closed => STREAM_CLOSED_RETENTION,
                    StreamState::Established => STREAM_IDLE_TIMEOUT,
                    StreamState::New | StreamState::SynSent | StreamState::SynReceived => {
                        STREAM_ESTABLISH_TIMEOUT
                    }
                };
                (now.duration_since(stream.last_activity) >= timeout).then_some((
                    stream.destination,
                    stream.remote,
                    stream.connection.state,
                ))
            });
            if let Some((local, remote, state)) = expired {
                let removed = self.remove_stream(id);
                self.stream_accepted.retain(|accepted| *accepted != id);
                if let Some(mut stream) = removed
                    && state == StreamState::Established
                {
                    let reset = stream.connection.reset();
                    let _ = self.send_stream_packet(local, remote, &reset);
                }
                continue;
            }
            self.flush_stream_write(id)?;
            let resend = {
                let Some(stream) = self.streams.get_mut(&id) else {
                    continue;
                };
                let nacked = stream.connection.take_resend_request();
                if stream.connection.state != StreamState::Established
                    || stream.connection.unacked() == 0
                    || (!nacked && now.duration_since(stream.last_send) < Duration::from_secs(9))
                {
                    None
                } else {
                    match stream.connection.resend() {
                        Ok(Some(packet)) => {
                            stream.last_send = now;
                            Some((stream.destination, stream.remote, packet))
                        }
                        _ => None,
                    }
                }
            };
            if let Some((local, remote, packet)) = resend
                && self.destination_sessions.contains_key(&(local, remote))
            {
                let _ = self.send_stream_packet(local, remote, &packet);
            }
        }
        Ok(())
    }

    /// Start an ECIES-X25519 existing-session handshake to a remote destination
    /// using its stored LeaseSet encryption key and currently unexpired inbound
    /// leases. Unconfirmed handshakes retry with a fresh NS/ephemeral on the
    /// configured timer until deadline, refreshing remote-lease rotation.
    pub fn start_destination_message(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        message: &Message<'_>,
    ) -> Result<(), LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        let wall = self.wall()?;
        let mono = self.mono()?;
        if !self.local_destinations.contains_key(&local_destination) {
            return Err(LiveError::NotConfigured);
        }
        if !self.remote_destinations.contains_key(&remote_destination) {
            return Err(LiveError::NotConfigured);
        }
        let total_pending: usize = self.destination_pending.values().map(Vec::len).sum();
        if total_pending >= MAX_PENDING_DESTINATION_HANDSHAKES
            || self
                .destination_pending
                .get(&local_destination)
                .is_some_and(|pending| pending.len() >= 64)
        {
            return Err(LiveError::Capacity);
        }
        let (wire, waiting) = self.destination_initiation_wire(
            local_destination,
            remote_destination,
            message.kind(),
            message.id(),
            message.expires(),
            message.payload(),
            wall,
            mono,
        )?;
        self.send_destination_outer_wire(local_destination, remote_destination, &wire, wall, true)?;
        let now = Instant::now();
        let retry = self.settings.destination_handshake_retry;
        let next_retry = (!retry.is_zero()).then(|| now + retry);
        self.destination_pending
            .entry(local_destination)
            .or_default()
            .push(PendingDestinationHandshake {
                remote: remote_destination,
                waiting,
                kind: message.kind(),
                id: message.id(),
                expires: message.expires(),
                payload: message.payload().to_vec(),
                started: now,
                attempts: 1,
                next_retry,
            });
        Ok(())
    }

    /// Seal one I2NP message clove in an established destination session and
    /// deliver it through a rotated remote inbound lease. Near tagset
    /// exhaustion this proposes a NextKey rotation; periodic traffic also
    /// requests an encrypted ratchet ACK.
    pub fn send_destination_message(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        message: &Message<'_>,
    ) -> Result<(), LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        let wall = self.wall()?;
        let mono = self.mono()?;
        if !self
            .destination_sessions
            .contains_key(&(local_destination, remote_destination))
        {
            return Err(LiveError::NotConfigured);
        }
        self.maybe_rotate_destination_session(local_destination, remote_destination, wall, mono)?;
        let now = Instant::now();
        let ask = self
            .destination_session_runtime
            .get(&(local_destination, remote_destination))
            .and_then(|runtime| runtime.last_ack_request)
            .is_none_or(|last| now.duration_since(last) >= DESTINATION_ACK_REQUEST_INTERVAL);
        let wire = self.seal_destination_clove_wire(
            local_destination,
            remote_destination,
            GarlicDelivery::Destination(DestinationHash::from_bytes(
                *remote_destination.as_bytes(),
            )),
            message.kind(),
            message.id(),
            message.expires(),
            message.payload(),
            ask,
            wall,
            mono,
        )?;
        self.send_destination_payload_wire(local_destination, remote_destination, &wire, wall)?;
        if let Some(runtime) = self
            .destination_session_runtime
            .get_mut(&(local_destination, remote_destination))
        {
            runtime.last_activity = Some(now);
            if ask {
                runtime.last_ack_request = Some(now);
                runtime.ack_requests_sent = runtime.ack_requests_sent.saturating_add(1);
            }
        }
        Ok(())
    }

    fn process_local_destination_message(
        &mut self,
        message: &Message<'_>,
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        let mono = self.mono()?;
        if message.kind() != Kind::Garlic {
            return Ok(());
        }
        let local_hashes: Vec<Hash32> = self.local_destinations.keys().copied().collect();
        // 1. Established session open.
        if self.open_existing_destination_message(message, wall, mono)? {
            return Ok(());
        }
        // 2. Handshake reply completion.
        if let Ok(reply) = Reply::parse(message, wall) {
            let reply_tag = reply.tag();
            for local_hash in &local_hashes {
                let Some(pending) = self.destination_pending.remove(local_hash) else {
                    continue;
                };
                let (matched, kept): (Vec<_>, Vec<_>) = pending
                    .into_iter()
                    .partition(|pending| pending.waiting.matches_tag(reply_tag));
                if !kept.is_empty() {
                    self.destination_pending.insert(*local_hash, kept);
                }
                if matched.is_empty() {
                    continue;
                }
                let receive_window = self.ratchet_receive_window(*local_hash);
                let mut response_events = Vec::new();
                let mut any_success = false;
                for pending in matched {
                    let remote = pending.remote;
                    let sid = self.allocate_session()?;
                    let finished = pending.waiting.finish_with_window(
                        &reply,
                        sid,
                        wall,
                        mono,
                        receive_window,
                        |inner| (inner.kind(), inner.id(), inner.payload().to_vec()),
                    );
                    if let Ok((existing, (kind, id, payload))) = finished {
                        let mut adopt_ok = false;
                        if let Some(local) = self.local_destinations.get_mut(local_hash)
                            && local.sessions.adopt(existing, mono).is_ok()
                        {
                            adopt_ok = true;
                        }
                        if adopt_ok {
                            any_success = true;
                            self.register_destination_session(*local_hash, remote, sid);
                            if !payload.is_empty() {
                                response_events.push(DestinationReceived {
                                    destination: *local_hash,
                                    remote,
                                    kind,
                                    id,
                                    payload,
                                });
                            }
                        }
                    }
                }
                if any_success {
                    self.deliver_destination_events(response_events)?;
                    return Ok(());
                }
            }
        }
        // 3. New initiation.
        if let Ok(first) = Initiation::parse(message, wall) {
            let remotes: Vec<(Hash32, RemoteLeaseInfo)> = self
                .remote_destinations
                .iter()
                .map(|(hash, info)| (*hash, info.clone()))
                .collect();
            for local_hash in &local_hashes {
                let receive_window = self.ratchet_receive_window(*local_hash);
                for (remote_hash, info) in &remotes {
                    let sid = self.allocate_session()?;
                    let accepted_inner = {
                        let Some(local) = self.local_destinations.get_mut(local_hash) else {
                            continue;
                        };
                        local.listener.accept(
                            &first,
                            &X25519Public::from_bytes(info.key),
                            wall,
                            mono,
                            |inner| (inner.kind(), inner.id(), inner.payload().to_vec()),
                        )
                    };
                    let Ok((accepted, (kind, id, payload))) = accepted_inner else {
                        continue;
                    };
                    if info.first_usable_lease(wall).is_none() {
                        continue;
                    }
                    let mut stream_consumed = None;
                    let mut stream_created = false;
                    let mut stream_handled = false;
                    let response_payload = if kind == Kind::Data
                        && let Ok(data) = decode_data_message(&payload, MAX_DATAGRAM_SIZE)
                        && data.protocol == PROTOCOL_STREAMING
                    {
                        stream_handled = true;
                        match self.accept_stream_syn(*local_hash, *remote_hash, &data.payload)? {
                            Some((stream_id, reply, created)) => {
                                stream_consumed = Some(stream_id);
                                stream_created = created;
                                encode_data_message(
                                    0,
                                    0,
                                    PROTOCOL_STREAMING,
                                    &reply.encode(STREAM_MAX_PACKET_SIZE)?,
                                )?
                            }
                            None => Vec::new(),
                        }
                    } else {
                        Vec::new()
                    };
                    let response = Message::new(
                        Kind::Data,
                        Self::random_message_id()?,
                        Timestamp::from_millis(wall.millis().saturating_add(60_000)),
                        &response_payload,
                    )?;
                    let prepared = {
                        let Some(local) = self.local_destinations.get_mut(local_hash) else {
                            continue;
                        };
                        match ReplyFlight::prepare_with_window(
                            accepted,
                            response,
                            sid,
                            DESTINATION_SESSION_WIRE_BUDGET,
                            wall,
                            mono,
                            receive_window,
                        ) {
                            Ok((mut flight, existing)) => {
                                if local.sessions.adopt(existing, mono).is_ok() {
                                    let wire = flight.transmit(wall, mono).ok().map(<[u8]>::to_vec);
                                    Some((flight, wire))
                                } else {
                                    None
                                }
                            }
                            Err(_) => None,
                        }
                    };
                    let Some((flight, wire)) = prepared else {
                        if stream_created && let Some(stream_id) = stream_consumed {
                            self.remove_stream(stream_id);
                            self.stream_accepted.retain(|id| *id != stream_id);
                        }
                        continue;
                    };
                    self.register_destination_session(*local_hash, *remote_hash, sid);
                    let now = Instant::now();
                    let retry = self.settings.destination_handshake_retry;
                    self.destination_replies.insert(
                        (*local_hash, *remote_hash),
                        PendingDestinationReply {
                            flight,
                            deadline: now + self.settings.destination_handshake_timeout,
                            attempts: 1,
                            next_retry: (!retry.is_zero()).then(|| now + retry),
                        },
                    );
                    if let Some(wire) = wire
                        && let Err(error) = self.send_destination_outer_wire(
                            *local_hash,
                            *remote_hash,
                            &wire,
                            wall,
                            false,
                        )
                    {
                        self.note_log(
                            "warn",
                            "garlic",
                            format!("destination NSR send failed: {error:?}"),
                        );
                    }
                    let duplicate_payload =
                        self.handshake_payload_duplicate(*local_hash, *remote_hash, kind, id);
                    if !stream_handled
                        && !duplicate_payload
                        && (!payload.is_empty() || kind == Kind::Data)
                    {
                        self.deliver_destination_events(vec![DestinationReceived {
                            destination: *local_hash,
                            remote: *remote_hash,
                            kind,
                            id,
                            payload,
                        }])?;
                    }
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    fn closest_floodfill_routers(
        &mut self,
        target: Hash32,
        limit: usize,
        exclude: Option<RouterHash>,
    ) -> Result<Vec<RouterHash>, LiveError> {
        let wall = self.wall()?;
        let mut candidates = Vec::new();
        for (peer, raw) in self.engine.stored_routers(wall)? {
            if peer == self.identity() || Some(peer) == exclude || !self.is_trusted_router(&peer) {
                continue;
            }
            let Ok(info) = RouterInfo::parse(&raw) else {
                continue;
            };
            let is_floodfill = info.capabilities().is_some_and(|caps| caps.contains('f'));
            candidates.push((peer, is_floodfill));
        }
        Ok(select_closest_floodfills(target, candidates)
            .into_iter()
            .take(limit)
            .collect())
    }

    fn publish_leaseset_tunneled(
        &mut self,
        destination: Hash32,
        wall: Timestamp,
        body: &[u8],
        store_type: u8,
        peers: &[RouterHash],
    ) -> Result<usize, LiveError> {
        if !self.outbound_ready_for(Some(destination)) {
            return Err(LiveError::NoTunnel);
        }
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let payload = database_store(store_type, body, None)?;
        let mut sent = 0;
        let mut last_error = LiveError::NoTunnel;
        for &peer in peers {
            let message = Message::new(
                Kind::DatabaseStore,
                Self::random_message_id()?,
                expires,
                &payload,
            )?;
            match self.send_via_tunnel_for(Some(destination), peer, &message) {
                Ok(cells) if cells > 0 => sent += 1,
                Ok(_) => {}
                Err(error) => last_error = error,
            }
        }
        if sent > 0 { Ok(sent) } else { Err(last_error) }
    }

    fn publish_leaseset_routed(
        &mut self,
        destination: Hash32,
        routing_key: Hash32,
        wall: Timestamp,
        body: &[u8],
        store_type: u8,
        peers: &[RouterHash],
    ) -> Result<usize, LiveError> {
        let floodfills = self.closest_floodfill_routers(routing_key, 8, None)?;
        if !floodfills.is_empty()
            && self.outbound_ready_for(Some(destination))
            && let Ok(sent) =
                self.publish_leaseset_tunneled(destination, wall, body, store_type, &floodfills)
            && sent > 0
        {
            return Ok(sent);
        }
        self.publish_leaseset_body(wall, body, store_type, peers)
    }

    fn local_leaseset_publishable(&self, destination: Hash32) -> bool {
        self.stream_policies
            .get(&destination)
            .and_then(|options| options.dont_publish_lease_set)
            != Some(true)
    }

    /// Publish the local destination's LeaseSet2 to the closest stored
    /// floodfills through the active outbound tunnel, falling back to direct
    /// signed DatabaseStore messages on `peers`.
    pub fn publish_local_leaseset(
        &mut self,
        destination: Hash32,
        peers: &[RouterHash],
    ) -> Result<usize, LiveError> {
        if !self.local_leaseset_publishable(destination) {
            return Err(LiveError::Config);
        }
        let body = self.build_local_leaseset(destination)?;
        let wall = self.wall()?;
        let store_type = self.local_lease_set_type(destination);
        let routing_key = self.local_leaseset_routing_key(destination, &body)?;
        let sent =
            self.publish_leaseset_routed(destination, routing_key, wall, &body, store_type, peers)?;
        self.mark_local_leaseset_published(destination, &body);
        self.leaseset_withdrawn.remove(&destination);
        Ok(sent)
    }

    /// Publish a local LeaseSet2 through the outbound tunnel to explicit router
    /// targets (typically selected floodfills).
    pub fn publish_local_leaseset_via_tunnel(
        &mut self,
        destination: Hash32,
        peers: &[RouterHash],
    ) -> Result<usize, LiveError> {
        if !self.local_leaseset_publishable(destination) {
            return Err(LiveError::Config);
        }
        let body = self.build_local_leaseset(destination)?;
        let wall = self.wall()?;
        let store_type = self.local_lease_set_type(destination);
        let sent = self.publish_leaseset_tunneled(destination, wall, &body, store_type, peers)?;
        self.mark_local_leaseset_published(destination, &body);
        self.leaseset_withdrawn.remove(&destination);
        Ok(sent)
    }

    /// Publish an immediately-expiring zero-lease LeaseSet2 withdrawal.
    pub fn withdraw_local_leaseset(
        &mut self,
        destination: Hash32,
        peers: &[RouterHash],
    ) -> Result<usize, LiveError> {
        let wall = self.wall()?;
        let body = self.build_withdrawal_leaseset(destination, wall)?;
        let store_type = self.local_lease_set_type(destination);
        let routing_key = self.local_leaseset_routing_key(destination, &body)?;
        let sent =
            self.publish_leaseset_routed(destination, routing_key, wall, &body, store_type, peers)?;
        self.mark_local_leaseset_published(destination, &body);
        self.leaseset_withdrawn.insert(destination);
        Ok(sent)
    }

    /// Publish an immediately-expiring zero-lease LeaseSet2 withdrawal through
    /// the outbound tunnel to explicit router targets.
    pub fn withdraw_local_leaseset_via_tunnel(
        &mut self,
        destination: Hash32,
        peers: &[RouterHash],
    ) -> Result<usize, LiveError> {
        let wall = self.wall()?;
        let body = self.build_withdrawal_leaseset(destination, wall)?;
        let store_type = self.local_lease_set_type(destination);
        let sent = self.publish_leaseset_tunneled(destination, wall, &body, store_type, peers)?;
        self.mark_local_leaseset_published(destination, &body);
        self.leaseset_withdrawn.insert(destination);
        Ok(sent)
    }

    fn publish_leaseset_body(
        &mut self,
        wall: Timestamp,
        body: &[u8],
        store_type: u8,
        peers: &[RouterHash],
    ) -> Result<usize, LiveError> {
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let payload = database_store(store_type, body, None)?;
        let message = Message::new(
            Kind::DatabaseStore,
            Self::random_message_id()?,
            expires,
            &payload,
        )?;
        let mut sent = 0usize;
        for &peer in peers {
            match self.send_i2np(peer, &message) {
                Ok(()) => sent += 1,
                Err(LiveError::NotConnected) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(sent)
    }

    fn publish_local_leasesets_tick(&mut self) {
        let interval = self.settings.lease_set_publish_interval;
        if interval.is_zero() || !self.online {
            return;
        }
        if self.local_destinations.is_empty() {
            return;
        }
        if self
            .last_leaseset_publish
            .is_some_and(|last| last.elapsed() < interval)
        {
            return;
        }
        let destinations: Vec<Hash32> = self.local_destinations.keys().copied().collect();
        let peers = self.established_peers();
        let Ok(wall) = self.wall() else {
            return;
        };
        for destination in destinations {
            if self.destination_tunnel_idle(destination)
                || self.leaseset_withdrawn.contains(&destination)
                || !self.has_inbound_for(destination)
                || !self.local_leaseset_publishable(destination)
            {
                continue;
            }
            let store_type = self.local_lease_set_type(destination);
            let Ok(body) = self.build_local_leaseset(destination) else {
                continue;
            };
            let flags = if store_type == ENCRYPTED {
                EncryptedLeaseSet::parse(&body).ok().map(|set| set.flags())
            } else {
                LeaseSet::parse(STANDARD, &body)
                    .ok()
                    .and_then(|set| set.flags())
            };
            // Skip unpublished/encrypted-publication LeaseSets; database_store
            // also rejects those flags, but avoid building/sending them.
            if flags.is_some_and(|flags| flags & 6 != 0) {
                continue;
            }
            let Ok(routing_key) = self.local_leaseset_routing_key(destination, &body) else {
                continue;
            };
            if self
                .publish_leaseset_routed(destination, routing_key, wall, &body, store_type, &peers)
                .is_ok()
            {
                self.mark_local_leaseset_published(destination, &body);
            }
        }
        self.last_leaseset_publish = Some(Instant::now());
    }

    /// Start a bounded iterative RouterInfo lookup using currently connected
    /// peers as initial seeds, preferring connected floodfills.
    pub fn lookup_router(&mut self, target: RouterHash) -> Result<(), LiveError> {
        self.lookup_router_inner(target, false, false, None)
    }

    /// Start a background exploratory RouterInfo lookup. Floodfill search
    /// replies populate the bounded discovered-router queue used by the live
    /// NetDb discovery tick.
    pub fn explore_router(&mut self, target: RouterHash) -> Result<(), LiveError> {
        self.lookup_router_inner(target, true, true, None)
    }

    fn lookup_router_inner(
        &mut self,
        target: RouterHash,
        exploratory: bool,
        background: bool,
        preferred: Option<RouterHash>,
    ) -> Result<(), LiveError> {
        let key = Hash32::from_bytes(*target.as_bytes());
        if self.lookups.contains_key(&key) {
            return Ok(());
        }
        let wall = self.wall()?;
        if target == self.identity() || self.engine.get_router(target, wall)?.is_some() {
            if !background {
                self.lookup_results.push((target, true));
            }
            return Ok(());
        }
        let seeds = self.router_lookup_seeds(preferred, wall)?;
        if seeds.is_empty() {
            return Err(LiveError::NotConnected);
        }
        let ticket = self
            .engine
            .start_lookup_with_seeds(Key::Router(key), &seeds, self.mono()?)?;
        self.lookups.insert(
            key,
            LookupJob {
                ticket,
                current_attempt: None,
                encrypted: None,
                lease_set: false,
                tunneled: false,
                exploratory,
                background,
                local_destination: None,
                encrypted_lease_set: None,
            },
        );
        self.drive_lookups()?;
        Ok(())
    }

    fn router_lookup_seeds(
        &mut self,
        preferred: Option<RouterHash>,
        wall: Timestamp,
    ) -> Result<Vec<RouterHash>, LiveError> {
        let established = self.established_peers();
        let mut seeds = Vec::new();
        if let Some(peer) = preferred
            && established.contains(&peer)
        {
            seeds.push(peer);
        }
        for &peer in &established {
            if seeds.len() >= NETDB_LOOKUP_SEEDS {
                break;
            }
            if seeds.contains(&peer) {
                continue;
            }
            let floodfill = self.engine.get_router(peer, wall)?.is_some_and(|raw| {
                RouterInfo::parse(&raw)
                    .is_ok_and(|info| info.capabilities().is_some_and(|caps| caps.contains('f')))
            });
            if floodfill {
                seeds.push(peer);
            }
        }
        for peer in established {
            if seeds.len() >= NETDB_LOOKUP_SEEDS {
                break;
            }
            if !seeds.contains(&peer) {
                seeds.push(peer);
            }
        }
        Ok(seeds)
    }

    fn note_discovered_routers(
        &mut self,
        routers: &[RouterHash],
        source: Option<RouterHash>,
        wall: Timestamp,
    ) {
        if routers.is_empty()
            || !self.online
            || self.engine.router_count() >= NETDB_DISCOVERY_ROUTER_LIMIT
        {
            return;
        }
        let local = self.identity();
        for &router in routers {
            if router == local
                || router.as_bytes() == &[0; 32]
                || !self.is_trusted_router(&router)
                || self.discovered_queued.len() >= NETDB_MAX_DISCOVERY_QUEUE
                || self.discovered_queued.contains(&router)
            {
                continue;
            }
            if matches!(self.engine.get_router(router, wall), Ok(Some(_))) {
                continue;
            }
            self.discovered_queued.insert(router);
            self.discovery_queue
                .push_back(DiscoveredRouter { router, source });
        }
    }

    fn netdb_discovery_cadence(&self) -> (Duration, Duration, usize, usize) {
        let routers = self.router_count();
        if routers < 1_000 {
            (Duration::from_secs(10), Duration::from_millis(750), 4, 12)
        } else if routers < 6_000 {
            (Duration::from_secs(30), Duration::from_millis(1_200), 2, 8)
        } else {
            (Duration::from_secs(60), Duration::from_millis(1_500), 1, 4)
        }
    }

    /// Start background RouterInfo lookups for queued search-reply hints.
    /// The hinting peer is queried first, then connected floodfills.
    pub fn request_discovered_routers(&mut self, limit: usize) -> Result<usize, LiveError> {
        if !self.online {
            return Ok(0);
        }
        if self.engine.router_count() >= NETDB_DISCOVERY_ROUTER_LIMIT {
            self.discovery_queue.clear();
            self.discovered_queued.clear();
            return Ok(0);
        }
        let mut started = 0usize;
        while started < limit && self.lookups.len() < NETDB_MAX_LOOKUPS {
            let Some(discovered) = self.discovery_queue.pop_front() else {
                break;
            };
            self.discovered_queued.remove(&discovered.router);
            let target = discovered.router;
            let wall = self.wall()?;
            if target == self.identity()
                || !self.is_trusted_router(&target)
                || self.engine.get_router(target, wall)?.is_some()
            {
                continue;
            }
            let key = Hash32::from_bytes(*target.as_bytes());
            if self.lookups.contains_key(&key) {
                continue;
            }
            match self.lookup_router_inner(target, false, true, discovered.source) {
                Ok(()) => started += 1,
                Err(LiveError::NotConnected) => {
                    self.discovered_queued.insert(target);
                    self.discovery_queue.push_front(discovered);
                    break;
                }
                Err(_) => {}
            }
        }
        Ok(started)
    }

    fn netdb_discovery_tick(&mut self) -> Result<(), LiveError> {
        if !self.online {
            return Ok(());
        }
        if self.engine.router_count() >= NETDB_DISCOVERY_ROUTER_LIMIT {
            self.discovery_queue.clear();
            self.discovered_queued.clear();
            return Ok(());
        }
        let (explore_interval, discovery_interval, per_tick, max_lookups) =
            self.netdb_discovery_cadence();
        let now = Instant::now();
        if self.last_exploration.elapsed() >= explore_interval && self.lookups.len() < max_lookups {
            self.last_exploration = now;
            for _ in 0..4 {
                let bytes: [u8; 32] = ghosts_i2p_crypto::modern::rng::random_array()
                    .map_err(|_| LiveError::Entropy)?;
                let target = RouterHash::from_bytes(bytes);
                let key = Hash32::from_bytes(bytes);
                if target == self.identity() || self.lookups.contains_key(&key) {
                    continue;
                }
                let wall = self.wall()?;
                if self.engine.get_router(target, wall)?.is_some() {
                    continue;
                }
                if self.lookup_router_inner(target, true, true, None).is_ok() {
                    break;
                }
                if self.established_peers().is_empty() {
                    break;
                }
            }
        }
        if self.last_discovery.elapsed() >= discovery_interval && self.lookups.len() < max_lookups {
            self.last_discovery = now;
            let budget = per_tick.min(max_lookups - self.lookups.len());
            let _ = self.request_discovered_routers(budget)?;
        }
        Ok(())
    }

    /// Start a bounded tunneled RouterInfo lookup. Queries travel through the
    /// active outbound tunnel and replies return through the active inbound
    /// lease; candidate seeds are limited to trusted stored routers and never
    /// include the inbound reply gateway.
    pub fn lookup_router_tunneled(&mut self, target: RouterHash) -> Result<(), LiveError> {
        let key = Hash32::from_bytes(*target.as_bytes());
        if self.lookups.contains_key(&key) {
            return Ok(());
        }
        let wall = self.wall()?;
        if target == self.identity() || self.engine.get_router(target, wall)?.is_some() {
            self.lookup_results.push((target, true));
            return Ok(());
        }
        let Some((gateway, _)) = self.global_inbound_lease() else {
            return Err(LiveError::NoTunnel);
        };
        if self
            .outbound_pool
            .as_ref()
            .is_none_or(|pool| pool.active() == 0)
        {
            return Err(LiveError::NoTunnel);
        }
        let mut floodfills = Vec::new();
        let mut others = Vec::new();
        for (peer, raw) in self.engine.stored_routers(wall)? {
            if peer == self.identity()
                || peer == target
                || peer == gateway
                || !self.is_trusted_router(&peer)
                || floodfills.contains(&peer)
                || others.contains(&peer)
            {
                continue;
            }
            let is_floodfill = RouterInfo::parse(&raw)
                .is_ok_and(|info| info.capabilities().is_some_and(|caps| caps.contains('f')));
            if is_floodfill {
                floodfills.push(peer);
            } else {
                others.push(peer);
            }
        }
        let seeds: Vec<RouterHash> = floodfills
            .into_iter()
            .chain(others)
            .take(NETDB_LOOKUP_SEEDS)
            .collect();
        if seeds.is_empty() {
            return Err(LiveError::NotConnected);
        }
        let ticket = self
            .engine
            .start_lookup_with_seeds(Key::Router(key), &seeds, self.mono()?)?;
        self.lookups.insert(
            key,
            LookupJob {
                ticket,
                current_attempt: None,
                encrypted: None,
                lease_set: false,
                tunneled: true,
                exploratory: false,
                background: false,
                local_destination: None,
                encrypted_lease_set: None,
            },
        );
        self.drive_lookups()?;
        Ok(())
    }

    /// Start a bounded iterative LeaseSet lookup. Prefer tunneled encrypted
    /// floodfill queries when an inbound reply lease and outbound tunnel exist,
    /// falling back to direct connected peers otherwise.
    pub fn lookup_leaseset(&mut self, destination: Hash32) -> Result<(), LiveError> {
        self.lookup_leaseset_inner(destination, None)
    }

    /// LeaseSet lookup scoped to a local destination's isolated tunnel pool.
    pub fn lookup_leaseset_for(
        &mut self,
        local_destination: Hash32,
        destination: Hash32,
    ) -> Result<(), LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        self.lookup_leaseset_inner(destination, Some(local_destination))
    }

    fn lookup_leaseset_inner(
        &mut self,
        destination: Hash32,
        local_destination: Option<Hash32>,
    ) -> Result<(), LiveError> {
        if self.lookups.contains_key(&destination) {
            return Ok(());
        }
        let wall = self.wall()?;
        if let Some(raw) = self.engine.get_lease_set(destination, wall)? {
            self.remember_remote_leaseset(&raw, wall);
            self.lookup_results
                .push((RouterHash::from_bytes(*destination.as_bytes()), true));
            return Ok(());
        }
        let gateway = self
            .inbound_lease_for(local_destination)
            .map(|(gateway, _)| gateway);
        let tunneled_ready = gateway.is_some() && self.outbound_ready_for(local_destination);
        let mut tunneled = false;
        let mut seeds = Vec::new();
        if tunneled_ready {
            seeds = self.closest_floodfill_routers(destination, 16, gateway)?;
            tunneled = !seeds.is_empty();
        }
        if !tunneled {
            seeds = self.established_peers();
            seeds.truncate(NETDB_LOOKUP_SEEDS);
        }
        if seeds.is_empty() {
            return Err(LiveError::NotConnected);
        }
        let ticket = self.engine.start_lookup_with_seeds(
            Key::LeaseSet(destination),
            &seeds,
            self.mono()?,
        )?;
        self.lookups.insert(
            destination,
            LookupJob {
                ticket,
                current_attempt: None,
                encrypted: None,
                lease_set: true,
                tunneled,
                exploratory: false,
                background: false,
                local_destination,
                encrypted_lease_set: None,
            },
        );
        self.drive_lookups()?;
        Ok(())
    }

    /// Start a bounded lookup for an EncryptedLeaseSet2 stored at the current
    /// day's blinded store hash. `secret` decrypts DH or PSK client auth; the
    /// inner signed LeaseSet2 is admitted to NetDb and remembered as a normal
    /// remote destination on success.
    pub fn lookup_encrypted_leaseset(
        &mut self,
        blinded: BlindedPublicKey,
        secret: Option<ClientSecret>,
    ) -> Result<Hash32, LiveError> {
        self.lookup_encrypted_leaseset_inner(blinded, secret, None)
    }

    fn lookup_encrypted_leaseset_inner(
        &mut self,
        blinded: BlindedPublicKey,
        secret: Option<ClientSecret>,
        local_destination: Option<Hash32>,
    ) -> Result<Hash32, LiveError> {
        let wall = self.wall()?;
        let date = date_string(wall.seconds());
        let store_hash = blinded.store_hash(&date).map_err(|_| LiveError::Config)?;
        let key = Hash32::from_bytes(store_hash);
        if self.lookups.contains_key(&key) {
            return Ok(key);
        }
        let gateway = self
            .inbound_lease_for(local_destination)
            .map(|(gateway, _)| gateway);
        let tunneled_ready = gateway.is_some() && self.outbound_ready_for(local_destination);
        let mut tunneled = false;
        let mut seeds = Vec::new();
        if tunneled_ready {
            seeds = self.closest_floodfill_routers(key, 16, gateway)?;
            tunneled = !seeds.is_empty();
        }
        if !tunneled {
            seeds = self.established_peers();
            seeds.truncate(NETDB_LOOKUP_SEEDS);
        }
        if seeds.is_empty() {
            return Err(LiveError::NotConnected);
        }
        let ticket =
            self.engine
                .start_lookup_with_seeds(Key::LeaseSet(key), &seeds, self.mono()?)?;
        self.lookups.insert(
            key,
            LookupJob {
                ticket,
                current_attempt: None,
                encrypted: None,
                lease_set: true,
                tunneled,
                exploratory: false,
                background: false,
                local_destination,
                encrypted_lease_set: Some(EncryptedLeaseSetLookup { blinded, secret }),
            },
        );
        self.drive_lookups()?;
        Ok(key)
    }

    /// Return the destination hash learned from a decrypted blinded LeaseSet
    /// for this b33 key descriptor, if the lookup has completed.
    pub fn blinded_destination_resolved(&self, blinded: &BlindedPublicKey) -> Option<Hash32> {
        self.blinded_destinations.get(blinded.public_key()).copied()
    }

    /// Resolve an encrypted LeaseSet lookup using the PSK private key from the
    /// selected local destination's `i2cp.leaseSetPrivKey` policy.
    pub fn lookup_encrypted_leaseset_for(
        &mut self,
        local_destination: Hash32,
        blinded: BlindedPublicKey,
    ) -> Result<Hash32, LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        let secret = self
            .stream_policies
            .get(&local_destination)
            .and_then(|options| options.lease_set_priv_key)
            .map(ClientSecret::raw);
        self.lookup_encrypted_leaseset_inner(blinded, secret, Some(local_destination))
    }

    pub fn lookup_pending(&self, target: RouterHash) -> bool {
        self.lookups
            .contains_key(&Hash32::from_bytes(*target.as_bytes()))
    }

    pub fn lookup_count(&self) -> usize {
        self.lookups.len()
    }

    pub fn take_lookup_results(&mut self) -> Vec<(RouterHash, bool)> {
        std::mem::take(&mut self.lookup_results)
    }

    fn drive_lookups(&mut self) -> Result<(), LiveError> {
        if !self.online {
            return Ok(());
        }
        let mono = self.mono()?;
        self.lookup_replies
            .expire(mono)
            .map_err(|_| LiveError::Config)?;
        let keys: Vec<Hash32> = self.lookups.keys().copied().collect();
        for key in keys {
            let Some(mut job) = self.lookups.remove(&key) else {
                continue;
            };
            let target = RouterHash::from_bytes(*key.as_bytes());
            let wall = self.wall()?;
            let mono = self.mono()?;
            let found = if job.lease_set {
                if job.encrypted_lease_set.is_some() {
                    false
                } else {
                    self.engine.get_lease_set(key, wall)?.is_some()
                }
            } else {
                self.engine.get_router(target, wall)?.is_some()
            };
            if found {
                if let Some(old) = job.encrypted.take() {
                    self.lookup_replies.cancel(old);
                }
                let _ = self.engine.complete_lookup(job.ticket, wall, mono);
                if !job.background {
                    self.lookup_results.push((target, true));
                }
                continue;
            }
            match self.engine.requests.step(job.ticket, mono) {
                Ok(Step::Send(attempt)) => {
                    if let Some(old) = job.encrypted.take() {
                        self.lookup_replies.cancel(old);
                    }
                    let sent = if job.tunneled {
                        let query = match self.next_inbound_lease_for(job.local_destination) {
                            Some((gateway, tunnel)) if job.lease_set => self
                                .engine
                                .requests
                                .lease_set_query(attempt, gateway, tunnel, mono),
                            Some((gateway, tunnel)) => self
                                .engine
                                .requests
                                .router_query(attempt, gateway, tunnel, mono),
                            None => Err(ghosts_i2p_netdb::requests::Error::InvalidRoute),
                        };
                        match query {
                            Ok(query) => {
                                let result = if job.lease_set {
                                    self.send_leaseset_lookup_query(
                                        job.local_destination,
                                        attempt,
                                        query,
                                        wall,
                                        mono,
                                    )
                                } else {
                                    self.send_encrypted_lookup_query(
                                        job.local_destination,
                                        attempt,
                                        query,
                                        wall,
                                        mono,
                                    )
                                };
                                match result {
                                    Ok(Some(reply_attempt)) => {
                                        job.encrypted = Some(reply_attempt);
                                        true
                                    }
                                    Ok(None) | Err(_) => false,
                                }
                            }
                            Err(_) => false,
                        }
                    } else {
                        let query = if job.lease_set {
                            self.engine.requests.direct_lease_set_query(attempt, mono)
                        } else if job.exploratory {
                            self.engine.requests.direct_exploratory_query(attempt, mono)
                        } else {
                            self.engine.requests.direct_router_query(attempt, mono)
                        };
                        match query {
                            Ok(query) => match query.encode() {
                                Ok(payload) => {
                                    let expires = Timestamp::from_millis(
                                        wall.millis().saturating_add(10_000),
                                    );
                                    Message::new(
                                        Kind::DatabaseLookup,
                                        Self::random_message_id()?,
                                        expires,
                                        &payload,
                                    )
                                    .ok()
                                    .is_some_and(|message| {
                                        self.send_i2np(attempt.peer(), &message).is_ok()
                                    })
                                }
                                Err(_) => false,
                            },
                            Err(_) => false,
                        }
                    };
                    if sent {
                        job.current_attempt = Some(attempt);
                    } else {
                        let _ = self.engine.requests.failed(attempt, mono);
                    }
                    self.lookups.insert(key, job);
                }
                Ok(Step::Waiting) => {
                    self.lookups.insert(key, job);
                }
                Ok(Step::Exhausted) | Ok(Step::TimedOut) => {
                    if let Some(old) = job.encrypted.take() {
                        self.lookup_replies.cancel(old);
                    }
                    if !job.background {
                        self.lookup_results.push((target, false));
                    }
                }
                Err(_) => {
                    if let Some(old) = job.encrypted.take() {
                        self.lookup_replies.cancel(old);
                    }
                    if !job.background {
                        self.lookup_results.push((target, false));
                    }
                }
            }
        }
        Ok(())
    }

    /// Enable or configure the exploratory outbound tunnel pool on an existing node.
    pub fn enable_outbound_tunnels(
        &mut self,
        quantity: usize,
        hops: usize,
    ) -> Result<(), LiveError> {
        if !(1..=16).contains(&quantity) || !(1..=8).contains(&hops) {
            return Err(LiveError::Config);
        }
        if self.outbound_pool.is_none() {
            self.outbound_pool = Some(Pool::new(self.identity(), quantity, hops)?);
        }
        self.settings.tunnel_quantity = quantity;
        self.settings.tunnel_hops = hops;
        Ok(())
    }

    /// Aggregate active outbound tunnels across exploratory and destination pools.
    pub fn tunnel_active(&self) -> usize {
        self.outbound_pool.as_ref().map_or(0, |pool| pool.active())
            + self
                .destination_pools
                .values()
                .map(|pool| pool.outbound.active())
                .sum::<usize>()
    }

    pub fn tunnel_pending(&self) -> usize {
        self.outbound_pool.as_ref().map_or(0, |pool| pool.pending())
            + self
                .destination_pools
                .values()
                .map(|pool| pool.outbound.pending())
                .sum::<usize>()
    }

    pub(super) fn total_tunnel_build_stats(&self) -> (u64, u64) {
        let mut started = 0u64;
        let mut successful = 0u64;
        let pools = self
            .outbound_pool
            .iter()
            .chain(self.destination_pools.values().map(|pool| &pool.outbound));
        for pool in pools {
            let (a, b) = pool.build_stats();
            started = started.saturating_add(a);
            successful = successful.saturating_add(b);
        }
        (started, successful)
    }

    pub fn inbound_tunnel_count(&self) -> usize {
        self.inbound_ready.len()
            + self
                .destination_pools
                .values()
                .map(|pool| pool.inbound_ready.len())
                .sum::<usize>()
    }

    pub fn inbound_pending_count(&self) -> usize {
        self.inbound_pending.len()
            + self
                .destination_pools
                .values()
                .map(|pool| pool.inbound_pending.len())
                .sum::<usize>()
    }

    /// First established inbound tunnel lease target: (gateway router, gateway
    /// receive tunnel ID advertised to remote senders).
    pub fn inbound_lease(&self) -> Option<(RouterHash, TunnelId)> {
        if let Some(lease) = self
            .inbound_ready
            .values()
            .next()
            .map(|tunnel| (tunnel.gateway().router, tunnel.gateway().tunnel))
        {
            return Some(lease);
        }
        self.destination_pools
            .values()
            .find_map(DestinationTunnelPool::first_inbound_lease)
    }

    fn global_inbound_lease(&self) -> Option<(RouterHash, TunnelId)> {
        self.inbound_ready
            .values()
            .next()
            .map(|tunnel| (tunnel.gateway().router, tunnel.gateway().tunnel))
    }

    fn random_tunnel_id() -> Result<TunnelId, LiveError> {
        for _ in 0..8 {
            let bytes: [u8; 4] =
                ghosts_i2p_crypto::modern::rng::random_array().map_err(|_| LiveError::Entropy)?;
            let value = u32::from_be_bytes(bytes);
            if value != 0 {
                return Ok(TunnelId::new(value));
            }
        }
        Err(LiveError::Entropy)
    }

    fn inbound_reply_in_use(
        &self,
        reply: MessageId,
        current: Option<&BTreeMap<MessageId, InboundPending>>,
    ) -> bool {
        self.inbound_pending.contains_key(&reply)
            || current.is_some_and(|pending| pending.contains_key(&reply))
            || self
                .destination_pools
                .values()
                .any(|pool| pool.inbound_pending.contains_key(&reply))
    }

    fn try_build_inbound(&mut self, wall: Timestamp, mono: Monotonic) -> Result<(), LiveError> {
        if self.settings.inbound_quantity == 0
            || self.inbound_ready.len() + self.inbound_pending.len()
                >= self.settings.inbound_quantity
            || Instant::now() < self.inbound_next_attempt
        {
            return Ok(());
        }
        let Ok(policy) = self.active_tunnel_policy(true) else {
            return Ok(());
        };
        let incoming_hops = if self.settings.inbound_hops == 0 {
            self.settings.tunnel_hops
        } else {
            self.settings.inbound_hops
        };
        let effective_hops = if policy.explicit_peers.is_empty() {
            incoming_hops
        } else {
            incoming_hops.min(policy.explicit_peers.len())
        };
        let peers = self.tunnel_peers(wall)?;
        if effective_hops == 0 || peers.len() < effective_hops {
            return Ok(());
        }
        let candidates: Vec<Candidate> = peers.iter().map(|peer| peer.candidate).collect();
        let local_id = self.identity();
        let Ok(route) = select_path_with_policy(
            &mut self.engine.profiles,
            local_id,
            &candidates,
            &[],
            effective_hops,
            mono,
            &policy,
        ) else {
            return Ok(());
        };
        let mut hops = Vec::with_capacity(route.len());
        for router in route {
            let Some(peer) = peers.iter().find(|peer| peer.candidate.peer == router) else {
                return Ok(());
            };
            hops.push(Hop {
                target: Target {
                    router,
                    tunnel: Self::random_tunnel_id()?,
                },
                key: peer.key,
            });
        }
        let Ok(inbound) = Inbound::new(
            hops,
            Target {
                router: local_id,
                tunnel: Self::random_tunnel_id()?,
            },
        ) else {
            return Ok(());
        };
        let mut reply = Self::random_message_id()?;
        while self.inbound_reply_in_use(reply, None) {
            reply = Self::random_message_id()?;
        }
        let Ok((pending, payload)) = inbound.request(reply, wall, mono) else {
            return Ok(());
        };
        let first = pending.gateway().router;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let message = Message::new(Kind::ShortTunnelBuild, reply, expires, &payload)?;
        self.inbound_pending.insert(reply, pending);
        self.inbound_next_attempt = Instant::now() + Duration::from_secs(10);
        let _ = self.send_i2np(first, &message);
        Ok(())
    }

    fn dispatch_outbound_build_request(
        &mut self,
        request: TunnelBuildRequest,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<(), LiveError> {
        if let Some((tag, key)) = request.reply_credential {
            if self.build_replies.len() >= 64 || self.build_replies.contains_key(&tag) {
                return Ok(());
            }
            let until = Monotonic::from_micros(mono.micros().saturating_add(30_000_000));
            let Ok(pending) = OneWayReplyKey::new(Zeroizing::new(key), tag)
                .and_then(|key| key.expect(mono, until))
            else {
                return Ok(());
            };
            self.build_replies.insert(tag, pending);
        }
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let message = Message::new(
            Kind::ShortTunnelBuild,
            request.reply,
            expires,
            &request.payload,
        )?;
        let _ = self.send_i2np(request.first, &message);
        Ok(())
    }

    fn tick_destination_pool(
        &mut self,
        destination: Hash32,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<(), LiveError> {
        let Some(mut state) = self.destination_pools.remove(&destination) else {
            return Ok(());
        };
        let result = (|| -> Result<(), LiveError> {
            state
                .inbound_ready
                .retain(|_, tunnel| !tunnel.expired(mono));
            let stale: Vec<MessageId> = state
                .inbound_pending
                .iter()
                .filter(|(_, pending)| {
                    mono.micros().saturating_sub(pending.started().micros()) >= 30_000_000
                })
                .map(|(reply, _)| *reply)
                .collect();
            for reply in stale {
                state.inbound_pending.remove(&reply);
            }
            state.outbound.advance(mono)?;
            if state.idle {
                return Ok(());
            }
            // Per-destination inbound tunnel builds.
            let inbound_quantity = usize::from(state.options.inbound.quantity);
            let usable_inbound = state
                .inbound_ready
                .values()
                .filter(|tunnel| state.inbound_latency_fits(tunnel))
                .count();
            if inbound_quantity > 0
                && usable_inbound + state.inbound_pending.len() < inbound_quantity
                && Instant::now() >= state.inbound_next_attempt
            {
                let policy = state.inbound_policy();
                let hops = sample_variance_hops(
                    usize::from(state.options.inbound.length),
                    state.options.inbound.variance,
                    policy.explicit_peers.len(),
                )?;
                let peers = self.tunnel_peers(wall)?;
                if hops != 0 && peers.len() >= hops {
                    let candidates: Vec<Candidate> =
                        peers.iter().map(|peer| peer.candidate).collect();
                    let local_id = self.identity();
                    if let Ok(route) = select_path_with_policy(
                        &mut self.engine.profiles,
                        local_id,
                        &candidates,
                        &[],
                        hops,
                        mono,
                        &policy,
                    ) && route.len() == hops
                    {
                        let mut route_hops = Vec::with_capacity(hops);
                        let mut complete = true;
                        for router in route {
                            if let Some(peer) =
                                peers.iter().find(|peer| peer.candidate.peer == router)
                            {
                                route_hops.push(Hop {
                                    target: Target {
                                        router,
                                        tunnel: Self::random_tunnel_id()?,
                                    },
                                    key: peer.key,
                                });
                            } else {
                                complete = false;
                                break;
                            }
                        }
                        if complete
                            && let Ok(inbound) = Inbound::new(
                                route_hops,
                                Target {
                                    router: local_id,
                                    tunnel: Self::random_tunnel_id()?,
                                },
                            )
                        {
                            let mut reply = Self::random_message_id()?;
                            while self.inbound_reply_in_use(reply, Some(&state.inbound_pending)) {
                                reply = Self::random_message_id()?;
                            }
                            if let Ok((pending, payload)) = inbound.request(reply, wall, mono) {
                                let first = pending.gateway().router;
                                let expires =
                                    Timestamp::from_millis(wall.millis().saturating_add(60_000));
                                let message =
                                    Message::new(Kind::ShortTunnelBuild, reply, expires, &payload)?;
                                state.inbound_pending.insert(reply, pending);
                                state.inbound_next_attempt =
                                    Instant::now() + Duration::from_secs(10);
                                let _ = self.send_i2np(first, &message);
                            }
                        }
                    }
                }
            }
            // Per-destination outbound tunnel builds keep the reply target on
            // the same destination's inbound pool.
            let policy = state.outbound_policy();
            let base = usize::from(state.options.outbound.length);
            let span = i16::from(state.options.outbound.variance).abs();
            let mut lower =
                (i16::try_from(base).map_err(|_| LiveError::Config)? - span).max(1) as usize;
            if !policy.explicit_peers.is_empty() {
                lower = lower.min(policy.explicit_peers.len()).max(1);
            }
            let peers = self.tunnel_peers(wall)?;
            if lower > 0 && peers.len() >= lower {
                let reply = state.first_inbound_lease().map_or(
                    Target {
                        router: self.identity(),
                        tunnel: TunnelId::new(1),
                    },
                    |(router, tunnel)| Target { router, tunnel },
                );
                let request = state.outbound.tick_with_policy(
                    &mut self.engine.profiles,
                    &peers,
                    reply,
                    wall,
                    mono,
                    &policy,
                );
                if let Ok(Some(request)) = request {
                    self.dispatch_outbound_build_request(request, wall, mono)?;
                }
            }
            Ok(())
        })();
        self.destination_pools.insert(destination, state);
        result
    }

    fn accept_endpoint_cell(
        &mut self,
        cell: &[u8; 1024],
        mono: Monotonic,
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        let mut completed = Vec::new();
        for fragment in unpack(cell)? {
            if let Some(complete) = self.endpoint_reassembly.push(fragment, mono, wall)? {
                completed.push(complete);
            }
        }
        for complete in completed {
            self.deliver_tunnel_complete(complete, wall)?;
        }
        Ok(())
    }

    fn tunnel_peers(&mut self, wall: Timestamp) -> Result<Vec<PoolPeer>, LiveError> {
        let peer_count = self.established_peers().len();
        if let Some((at, count, cached)) = &self.tunnel_peer_cache
            && *count == peer_count
            && !cached.is_empty()
            && at.elapsed() < Duration::from_secs(5)
        {
            return Ok(cached
                .iter()
                .map(|peer| PoolPeer {
                    candidate: peer.candidate,
                    key: peer.key,
                })
                .collect());
        }
        let mut established = Vec::new();
        for connection in self.connections.values() {
            if !matches!(connection.state, State::Data { .. }) {
                continue;
            }
            if let Some(peer) = connection.peer {
                inherited_observed(&mut established, peer, connection);
            }
        }
        for (peer, ip) in self.ssu2_established_endpoints() {
            if !established.iter().any(|(existing, _)| *existing == peer) {
                established.push((peer, ip));
            }
        }
        let mut peers = Vec::new();
        for (peer, observed) in established {
            if !self.is_trusted_router(&peer) {
                continue;
            }
            let Some(raw) = self.engine.get_router(peer, wall)? else {
                continue;
            };
            let Ok(info) = RouterInfo::parse(&raw) else {
                continue;
            };
            if info
                .verify_envelope(
                    self.network(),
                    wall,
                    Duration::from_secs(27 * 3600),
                    Duration::from_secs(120),
                )
                .is_err()
            {
                continue;
            }
            let Some(x25519) = info.x25519_encryption_key() else {
                continue;
            };
            let Some(checked) = info
                .addresses()
                .iter()
                .filter(|address| matches!(address.transport, Transport::Ntcp2 | Transport::Ssu2))
                .find_map(|address| {
                    address
                        .check_with_reserved_policy(wall, self.config.reservedrange)
                        .ok()
                })
            else {
                continue;
            };
            let observed = checked.endpoint.map_or(observed, |endpoint| endpoint.ip());
            peers.push(PoolPeer {
                candidate: Candidate { peer, observed },
                key: X25519Public::from_bytes(x25519),
            });
        }
        self.tunnel_peer_cache = if peers.is_empty() {
            None
        } else {
            Some((
                Instant::now(),
                peer_count,
                peers
                    .iter()
                    .map(|peer| PoolPeer {
                        candidate: peer.candidate,
                        key: peer.key,
                    })
                    .collect(),
            ))
        };
        Ok(peers)
    }

    fn tunnel_tick(&mut self) -> Result<(), LiveError> {
        if !self.online
            || (self.outbound_pool.is_none()
                && self.settings.inbound_quantity == 0
                && self.destination_pools.is_empty())
        {
            return Ok(());
        }
        let wall = self.wall()?;
        let mono = self.mono()?;
        self.inbound_ready.retain(|_, tunnel| !tunnel.expired(mono));
        let expired = {
            self.build_replies
                .iter_mut()
                .filter_map(|(tag, pending)| {
                    matches!(pending.expire(mono), Ok(true)).then_some(*tag)
                })
                .collect::<Vec<_>>()
        };
        for tag in expired {
            self.build_replies.remove(&tag);
        }
        let stale = self
            .inbound_pending
            .iter()
            .filter(|(_, pending)| {
                mono.micros().saturating_sub(pending.started().micros()) >= 30_000_000
            })
            .map(|(reply, _)| *reply)
            .collect::<Vec<_>>();
        for reply in stale {
            self.inbound_pending.remove(&reply);
        }
        if self.settings.inbound_quantity > 0 {
            self.try_build_inbound(wall, mono)?;
        }
        if self.outbound_pool.is_some()
            && let Ok(policy) = self.active_tunnel_policy(false)
        {
            let effective_hops = if policy.explicit_peers.is_empty() {
                self.settings.tunnel_hops
            } else {
                self.settings.tunnel_hops.min(policy.explicit_peers.len())
            };
            if effective_hops > 0 {
                let peers = self.tunnel_peers(wall)?;
                if peers.len() >= effective_hops {
                    let reply = self.global_inbound_lease().map_or(
                        Target {
                            router: self.identity(),
                            tunnel: TunnelId::new(1),
                        },
                        |(router, tunnel)| Target { router, tunnel },
                    );
                    let request = if let Some(pool) = self.outbound_pool.as_mut() {
                        pool.tick_with_policy(
                            &mut self.engine.profiles,
                            &peers,
                            reply,
                            wall,
                            mono,
                            &policy,
                        )
                        .ok()
                        .flatten()
                    } else {
                        None
                    };
                    if let Some(request) = request {
                        self.dispatch_outbound_build_request(request, wall, mono)?;
                    }
                }
            }
        }
        let destinations: Vec<Hash32> = self.destination_pools.keys().copied().collect();
        for destination in destinations {
            self.tick_destination_pool(destination, wall, mono)?;
        }
        Ok(())
    }

    fn finish_outbound_tunnel(
        &mut self,
        message: &Message<'_>,
        wall: Timestamp,
        mono: Monotonic,
    ) -> bool {
        if self
            .outbound_pool
            .as_mut()
            .is_some_and(|pool| pool.pending_contains(message.id()))
        {
            if let Some(pool) = self.outbound_pool.as_mut() {
                let _ = pool.finish(message, wall, mono);
            }
            return true;
        }
        for pool in self.destination_pools.values_mut() {
            if pool.outbound.pending_contains(message.id()) {
                let _ = pool.outbound.finish(message, wall, mono);
                return true;
            }
        }
        false
    }

    fn take_inbound_pending(
        &mut self,
        reply: MessageId,
    ) -> Option<(Option<Hash32>, InboundPending)> {
        if let Some(pending) = self.inbound_pending.remove(&reply) {
            return Some((None, pending));
        }
        for (&destination, pool) in self.destination_pools.iter_mut() {
            if let Some(pending) = pool.inbound_pending.remove(&reply) {
                return Some((Some(destination), pending));
            }
        }
        None
    }

    fn prepare_outbound_cells(
        &mut self,
        destination: Option<Hash32>,
        cells: Vec<ghosts_i2p_tunnel::data::Packed>,
        mono: Monotonic,
    ) -> Result<Vec<(RouterHash, [u8; 1028])>, LiveError> {
        let prepared = match destination {
            Some(destination) if self.destination_pools.contains_key(&destination) => {
                let Some(state) = self.destination_pools.get_mut(&destination) else {
                    return Err(LiveError::NoTunnel);
                };
                if state.outbound.active() == 0 {
                    return Err(LiveError::NoTunnel);
                }
                state.outbound.prepare(cells, mono)
            }
            _ => {
                let Some(pool) = self.outbound_pool.as_mut() else {
                    return Err(LiveError::NoTunnel);
                };
                if pool.active() == 0 {
                    return Err(LiveError::NoTunnel);
                }
                pool.prepare(cells, mono)
            }
        };
        prepared.map_err(|error| match error {
            TunnelError::Route | TunnelError::Time => LiveError::NoTunnel,
            other => LiveError::Tunnel(other),
        })
    }

    fn queue_tunnel_cells(
        &mut self,
        prepared: Vec<(RouterHash, [u8; 1028])>,
        expires: Timestamp,
    ) -> Result<usize, LiveError> {
        let mut sent = 0usize;
        for (router, wire) in prepared {
            let forwarded =
                Message::new(Kind::TunnelData, Self::random_message_id()?, expires, &wire)?;
            self.pending_outbound.push(PendingOutbound {
                peer: router,
                kind: forwarded.kind(),
                id: forwarded.id(),
                expires: forwarded.expires(),
                payload: forwarded.payload().to_vec(),
            });
            sent += 1;
        }
        self.flush_pending_outbound()?;
        Ok(sent)
    }

    fn send_via_tunnel_for(
        &mut self,
        destination: Option<Hash32>,
        target: RouterHash,
        message: &Message<'_>,
    ) -> Result<usize, LiveError> {
        let mono = self.mono()?;
        let cells = pack(Delivery::Router(target), message)?;
        let prepared = self.prepare_outbound_cells(destination, cells, mono)?;
        self.queue_tunnel_cells(prepared, message.expires())
    }

    /// Pack and send one I2NP message through an isolated destination pool when
    /// configured, otherwise through the exploratory outbound pool.
    pub fn send_via_destination_tunnel(
        &mut self,
        destination: Hash32,
        target: RouterHash,
        message: &Message<'_>,
    ) -> Result<usize, LiveError> {
        let destination = self.note_destination_activity(destination);
        self.send_via_tunnel_for(Some(destination), target, message)
    }

    /// Pack and send one I2NP message through the exploratory active outbound
    /// tunnel to the endpoint's `Delivery::Router(target)` instruction.
    pub fn send_via_tunnel(
        &mut self,
        target: RouterHash,
        message: &Message<'_>,
    ) -> Result<usize, LiveError> {
        self.send_via_tunnel_for(None, target, message)
    }

    fn send_to_lease_for(
        &mut self,
        destination: Option<Hash32>,
        gateway: RouterHash,
        lease_tunnel: TunnelId,
        message: &Message<'_>,
    ) -> Result<usize, LiveError> {
        let mono = self.mono()?;
        let delivery = Delivery::Tunnel(Target {
            router: gateway,
            tunnel: lease_tunnel,
        });
        let cells = pack(delivery, message)?;
        let prepared = self.prepare_outbound_cells(destination, cells, mono)?;
        self.queue_tunnel_cells(prepared, message.expires())
    }

    /// Deliver one I2NP message through the exploratory active outbound tunnel
    /// to a remote inbound tunnel lease target.
    pub fn send_to_lease(
        &mut self,
        gateway: RouterHash,
        lease_tunnel: TunnelId,
        message: &Message<'_>,
    ) -> Result<usize, LiveError> {
        self.send_to_lease_for(None, gateway, lease_tunnel, message)
    }

    /// Fetch and import one SU3 reseed archive over verified pure-Rust HTTPS.
    pub fn import_reseed_url(
        &mut self,
        url: &str,
        trust: &TrustStore,
        limits: &ReseedLimits,
        policy: &ghosts_i2p_netdb::reseed::FetchPolicy,
        proxy: Option<&str>,
    ) -> Result<usize, LiveError> {
        let bytes = crate::reseed_tls::fetch_https_su3_verified(url, policy, proxy)?;
        self.import_su3(&bytes, trust, limits)
    }

    /// Fetch and import one SU3 reseed archive over a bounded Yggdrasil mesh
    /// HTTP URL (literal mesh IPv6 only), still verifying SU3 signatures.
    pub fn import_yggdrasil_reseed_url(
        &mut self,
        url: &str,
        trust: &TrustStore,
        limits: &ReseedLimits,
        policy: &ghosts_i2p_netdb::reseed::FetchPolicy,
    ) -> Result<usize, LiveError> {
        let bytes = crate::reseed_tls::fetch_yggdrasil_su3_verified(url, policy)?;
        self.import_su3(&bytes, trust, limits)
    }

    /// Import one signed SU3 reseed archive into the validated store/DHT/profiles
    /// using a trusted certificate set.
    pub fn import_su3(
        &mut self,
        input: &[u8],
        trust: &TrustStore,
        limits: &ReseedLimits,
    ) -> Result<usize, LiveError> {
        let wall = self.wall()?;
        let batch = ingest_su3(
            input,
            trust,
            limits,
            self.network(),
            wall,
            Duration::from_secs(120),
        )?;
        let observed = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        let mut imported = 0usize;
        for bytes in &batch.routers {
            if self.admit_router_info(observed, bytes, wall).is_ok() {
                imported += 1;
            }
        }
        if imported == 0 {
            return Err(LiveError::Store);
        }
        Ok(imported)
    }

    /// Import a local operator-supplied ZIP of self-signed RouterInfos after
    /// per-record network, age, signature and size validation.
    pub fn import_zip(&mut self, input: &[u8], limits: &ReseedLimits) -> Result<usize, LiveError> {
        let wall = self.wall()?;
        let batch = ingest_zip(
            input,
            limits,
            self.network(),
            wall,
            Duration::from_secs(120),
        )?;
        let observed = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        let mut imported = 0usize;
        for bytes in &batch.routers {
            if self.admit_router_info(observed, bytes, wall).is_ok() {
                imported += 1;
            }
        }
        if imported == 0 {
            return Err(LiveError::Store);
        }
        Ok(imported)
    }

    /// Verify and admit a single RouterInfo record (e.g. operator-provided seed).
    pub fn import_router_info(&mut self, bytes: &[u8]) -> Result<(), LiveError> {
        let wall = self.wall()?;
        let info = RouterInfo::parse(bytes)?;
        info.verify_envelope(
            self.network(),
            wall,
            Duration::from_secs(27 * 3600),
            Duration::from_secs(120),
        )?;
        let observed = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
        self.admit_router_info(observed, bytes, wall)?;
        Ok(())
    }

    /// Dial up to `limit` stored peers that advertise a validated public NTCP2
    /// or SSU2 endpoint. Floodfills are preferred up to half the new attempt
    /// budget so NetDb lookups normally have direct floodfill peers. The scan
    /// rotates through the store and counts failed attempts so a large NetDb
    /// cannot cause an unbounded parse/connect sweep on every auto-dial tick.
    pub fn connect_known_peers(&mut self, limit: usize) -> Result<usize, LiveError> {
        if limit == 0 {
            return Ok(0);
        }
        let wall = self.wall()?;
        let records = self.engine.stored_routers(wall)?;
        if records.is_empty() {
            return Ok(0);
        }
        let floodfill_cap = limit.div_ceil(2).max(1);
        let start = self.dial_cursor % records.len();
        let mut attempts = 0usize;
        let mut floodfill_attempts = 0usize;
        for floodfill_pass in [true, false] {
            for offset in 0..records.len() {
                if attempts >= limit || self.connections.len() >= self.settings.max_connections {
                    break;
                }
                if floodfill_pass && floodfill_attempts >= floodfill_cap {
                    break;
                }
                let (peer, raw) = &records[(start + offset) % records.len()];
                if *peer == self.identity()
                    || self.by_peer.contains_key(peer)
                    || self.ssu2_handle(peer).is_some()
                    || !self.is_trusted_router(peer)
                {
                    continue;
                }
                let Ok(info) = RouterInfo::parse(raw) else {
                    continue;
                };
                let is_floodfill = info
                    .capabilities()
                    .is_some_and(|caps| caps.contains('f') && !caps.contains('H'));
                if is_floodfill != floodfill_pass {
                    continue;
                }
                let ntcp = info.addresses().iter().find_map(|address| {
                    if address.transport != Transport::Ntcp2 {
                        return None;
                    }
                    let endpoint = address
                        .check_with_reserved_policy(wall, self.config.reservedrange)
                        .ok()?
                        .endpoint?;
                    match endpoint.ip() {
                        IpAddr::V4(_) if !self.config.ipv4 => None,
                        IpAddr::V6(_) if !self.config.ipv6 => None,
                        _ => Some(endpoint),
                    }
                });
                if let Some(target) = ntcp {
                    attempts += 1;
                    match self.connect(raw.clone(), target) {
                        Ok(_) => {
                            if is_floodfill {
                                floodfill_attempts += 1;
                            }
                        }
                        Err(error) => self.note_log(
                            "debug",
                            "ntcp2",
                            format!(
                                "connect to {} failed: {error:?}",
                                hex_bytes(peer.as_bytes())
                            ),
                        ),
                    }
                    continue;
                }
                if self.ssu2.is_some() {
                    let ssu2 = info.addresses().iter().find_map(|address| {
                        if address.transport != Transport::Ssu2 {
                            return None;
                        }
                        let endpoint = address
                            .check_with_reserved_policy(wall, self.config.reservedrange)
                            .ok()?
                            .endpoint?;
                        match endpoint.ip() {
                            IpAddr::V4(_) if !self.config.ipv4 => None,
                            IpAddr::V6(_) if !self.config.ipv6 => None,
                            _ => Some(endpoint),
                        }
                    });
                    if let Some(target) = ssu2 {
                        attempts += 1;
                        if self.connect_ssu2(raw.clone(), target).is_ok() && is_floodfill {
                            floodfill_attempts += 1;
                        }
                    }
                }
            }
        }
        self.dial_cursor = (start + attempts.max(1)) % records.len();
        Ok(attempts)
    }

    /// Persist only the public validated RouterInfo cache into the router store.
    pub fn save_cache(&mut self) -> Result<(), LiveError> {
        let wall = self.wall()?;
        self.engine.save_cache(wall)?;
        Ok(())
    }

    /// Refresh the signed local RouterInfo (preserving published addresses) and
    /// advertise it to currently connected peers.
    pub fn refresh_local_info(&mut self) -> Result<bool, LiveError> {
        let wall = self.wall()?;
        if !self.engine.refresh(wall)? {
            return Ok(false);
        }
        self.local_record = self.engine.descriptor()?.to_vec();
        let peers = self.established_peers();
        let _ = self.publish_router_info_to_floodfills(&peers)?;
        self.last_refresh = Instant::now();
        Ok(true)
    }

    /// Publish the local RouterInfo as a signed DatabaseStore to the closest
    /// stored floodfills through the exploratory outbound tunnel (falling back
    /// to direct connected peers). Without this, other routers only see our
    /// RouterInfo during inbound handshakes and cannot discover us for inbound
    /// NTCP2/SSU2 connections.
    pub fn publish_router_info_to_floodfills(
        &mut self,
        peers: &[RouterHash],
    ) -> Result<usize, LiveError> {
        if self.config.trust_hidden {
            return Ok(0);
        }
        let wall = self.wall()?;
        let local_key = Hash32::from_bytes(*self.identity().as_bytes());
        let mut floodfills = self.closest_floodfill_routers(local_key, 8, None)?;
        // Also include reachable connected floodfills outside the closest-8 set:
        // direct publication to them matches i2pd's connected-floodfill path and
        // makes a new router discoverable even if the closest floodfills are not
        // currently connected or tunnel delivery is slow.
        for peer in self.established_peers() {
            if floodfills.len() >= 16 {
                break;
            }
            if floodfills.contains(&peer) {
                continue;
            }
            if let Ok(Some(raw)) = self.engine.get_router(peer, wall)
                && let Ok(info) = RouterInfo::parse(&raw)
                && info.capabilities().is_some_and(|caps| caps.contains('f'))
            {
                floodfills.push(peer);
            }
        }
        let payload = database_store(0, &self.local_record, None)?;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let mut sent = 0usize;
        let tunnel_ready = self.outbound_ready_for(None);
        for &peer in &floodfills {
            let message = Message::new(
                Kind::DatabaseStore,
                Self::random_message_id()?,
                expires,
                &payload,
            )?;
            let connected = self.by_peer.contains_key(&peer) || self.ssu2_handle(&peer).is_some();
            if (connected && self.send_i2np(peer, &message).is_ok())
                || (tunnel_ready
                    && matches!(self.send_via_tunnel_for(None, peer, &message), Ok(cells) if cells > 0))
                || self.send_i2np(peer, &message).is_ok()
            {
                sent += 1;
            }
        }
        if sent == 0 {
            sent = self.publish_router_info(peers)?;
        }
        Ok(sent)
    }

    /// Send a DatabaseStore advertisement of this router's signed RouterInfo
    /// to the given currently-connected peers.
    pub fn publish_router_info(&mut self, peers: &[RouterHash]) -> Result<usize, LiveError> {
        if self.config.trust_hidden {
            return Ok(0);
        }
        let wall = self.wall()?;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let payload = database_store(0, &self.local_record, None)?;
        let message = Message::new(
            Kind::DatabaseStore,
            Self::random_message_id()?,
            expires,
            &payload,
        )?;
        let mut sent = 0usize;
        for &peer in peers {
            match self.send_i2np(peer, &message) {
                Ok(()) => sent += 1,
                Err(LiveError::NotConnected) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(sent)
    }

    /// Publish this router's RouterInfo with a direct DeliveryStatus token
    /// tracked by the bounded `Publication` state machine.
    pub fn publish_router_info_tracked(
        &mut self,
        peer: RouterHash,
    ) -> Result<MessageId, LiveError> {
        if self.config.trust_hidden {
            return Err(LiveError::HiddenRouter);
        }
        if !self.is_trusted_router(&peer) {
            return Err(LiveError::Untrusted);
        }
        let wall = self.wall()?;
        let mono = self.mono()?;
        let token = self.publication.begin(peer, mono)?;
        let reply = StoreReply {
            token: token.value(),
            tunnel: None,
            gateway: self.identity(),
        };
        let payload = database_store(0, &self.local_record, Some(&reply))?;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let message = Message::new(
            Kind::DatabaseStore,
            Self::random_message_id()?,
            expires,
            &payload,
        )?;
        self.send_i2np(peer, &message)?;
        self.publish_pending = Some((peer, token, Instant::now()));
        Ok(token)
    }

    pub fn publication_pending(&self) -> bool {
        self.publish_pending.is_some()
    }

    pub fn take_publish_results(&mut self) -> Vec<(RouterHash, bool)> {
        std::mem::take(&mut self.publish_results)
    }

    fn poll_publication(&mut self) {
        if let Some((peer, _token, started)) = self.publish_pending
            && started.elapsed() >= Duration::from_secs(10)
        {
            self.publish_pending = None;
            self.publish_results.push((peer, false));
        }
    }

    fn auto_dial_tick(&mut self) {
        if !self.online
            || self.settings.auto_dial == 0
            || self.connections.len() >= self.settings.auto_dial
            || self.last_dial.elapsed() < Duration::from_secs(2)
        {
            return;
        }
        let want = self.settings.auto_dial - self.connections.len();
        let _ = self.connect_known_peers(want);
        self.last_dial = Instant::now();
    }

    /// Apply a gateway-discovered external IPv4 address to the local NTCP2
    /// RouterInfo when no explicit `--advertise`/`host` endpoint was supplied.
    /// Updates preserve other addresses, properties and the persistent IV,
    /// republish the new RouterInfo to established peers, and ignore private,
    /// loopback or otherwise non-public addresses under the default policy.
    pub fn apply_nat_external_ip(&mut self, address: Ipv4Addr) -> Result<bool, LiveError> {
        let ntcp_auto = self.settings.ntcp_enabled
            && self.settings.ntcp_published
            && self.settings.advertised.is_none();
        let ssu2_port = (self.settings.ssu2_published && self.settings.ssu2_advertised.is_none())
            .then(|| self.ssu2_listener_addr().map(|address| address.port()))
            .flatten();
        let ssu2_auto = ssu2_port.is_some();
        if !self.config.nat || (!ntcp_auto && !ssu2_auto) {
            return Ok(false);
        }
        let ip = IpAddr::V4(address);
        if self.config.reservedrange && !is_public_ip(ip) {
            return Ok(false);
        }
        let wall = self.wall()?;
        let descriptor = self.engine.descriptor()?.to_vec();
        let info = RouterInfo::parse(&descriptor)?;
        let static_key = *self.engine.encryption_key().public_key().as_bytes();
        let s_b64 = encode_b64(&static_key)?;
        let host_text = ip.to_string();
        let mut entries: Vec<NatAddressEntry> = info
            .addresses()
            .iter()
            .map(|address| NatAddressEntry {
                cost: address.cost,
                expires: address.expires,
                transport: match address.transport {
                    Transport::Ntcp2 => "NTCP2".to_owned(),
                    Transport::Ssu2 => "SSU2".to_owned(),
                    Transport::Unknown(name) => name.to_owned(),
                },
                options: address
                    .options
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
            })
            .collect();
        let mut changed = false;
        let mut has_clearnet_ntcp2 = false;
        let mut has_clearnet_ssu2 = false;
        for entry in &mut entries {
            let update_ntcp = entry.transport == "NTCP2" && ntcp_auto;
            let update_ssu2 = entry.transport == "SSU2" && ssu2_auto;
            if !update_ntcp && !update_ssu2
                || entry
                    .options
                    .iter()
                    .find(|(key, _)| key == "s")
                    .is_none_or(|(_, value)| value != &s_b64)
            {
                continue;
            }
            let Some(host) = entry
                .options
                .iter()
                .find(|(key, _)| key == "host")
                .map(|(_, value)| value.clone())
            else {
                continue;
            };
            if host.parse::<Ipv4Addr>().is_err() {
                continue;
            }
            if update_ntcp {
                has_clearnet_ntcp2 = true;
            }
            if update_ssu2 {
                has_clearnet_ssu2 = true;
            }
            if host != host_text {
                if let Some((_, value)) = entry.options.iter_mut().find(|(key, _)| key == "host") {
                    *value = host_text.clone();
                }
                changed = true;
            }
        }
        if (!ntcp_auto || has_clearnet_ntcp2) && !changed && (!ssu2_auto || has_clearnet_ssu2) {
            return Ok(false);
        }
        if ntcp_auto && !has_clearnet_ntcp2 {
            let existing_iv = entries.iter().find_map(|entry| {
                if entry.transport != "NTCP2"
                    || entry
                        .options
                        .iter()
                        .find(|(key, _)| key == "s")
                        .is_none_or(|(_, value)| value != &s_b64)
                {
                    return None;
                }
                entry
                    .options
                    .iter()
                    .find(|(key, _)| key == "i")
                    .map(|(_, value)| value.clone())
            });
            let i_b64 = match existing_iv {
                Some(key) => key,
                None => {
                    let iv: [u8; 16] = ghosts_i2p_crypto::modern::rng::random_array()
                        .map_err(|_| LiveError::Address)?;
                    encode_b64(&iv)?
                }
            };
            let port_text = self.listen_addr.port().to_string();
            let options = vec![
                ("host".to_owned(), host_text.clone()),
                ("i".to_owned(), i_b64),
                ("port".to_owned(), port_text),
                ("s".to_owned(), s_b64.clone()),
                ("v".to_owned(), "2".to_owned()),
            ];
            let stub = entries.iter().position(|entry| {
                entry.transport == "NTCP2"
                    && entry
                        .options
                        .iter()
                        .find(|(key, _)| key == "s")
                        .is_some_and(|(_, value)| value == &s_b64)
                    && !entry.options.iter().any(|(key, _)| key == "host")
            });
            if let Some(index) = stub {
                entries[index].cost = 3;
                entries[index].expires = Timestamp::from_millis(0);
                entries[index].options = options;
            } else {
                entries.push(NatAddressEntry {
                    cost: 3,
                    expires: Timestamp::from_millis(0),
                    transport: "NTCP2".to_owned(),
                    options,
                });
            }
            changed = true;
        }
        if ssu2_auto && !has_clearnet_ssu2 {
            let existing_intro = entries.iter().find_map(|entry| {
                if entry.transport != "SSU2"
                    || entry
                        .options
                        .iter()
                        .find(|(key, _)| key == "s")
                        .is_none_or(|(_, value)| value != &s_b64)
                {
                    return None;
                }
                entry
                    .options
                    .iter()
                    .find(|(key, _)| key == "i")
                    .map(|(_, value)| value.clone())
            });
            let i_b64 = match existing_intro {
                Some(key) => key,
                None => {
                    let intro: [u8; 32] = ghosts_i2p_crypto::modern::rng::random_array()
                        .map_err(|_| LiveError::Address)?;
                    encode_b64(&intro)?
                }
            };
            let port_text = ssu2_port.unwrap_or_default().to_string();
            let mtu_text = self
                .settings
                .ssu2_mtu4
                .filter(|mtu| *mtu != 0)
                .map(|mtu| mtu.to_string());
            let mut options = vec![
                ("caps".to_owned(), "BC".to_owned()),
                ("host".to_owned(), host_text.clone()),
                ("i".to_owned(), i_b64),
                ("port".to_owned(), port_text),
                ("s".to_owned(), s_b64.clone()),
                ("v".to_owned(), "2".to_owned()),
            ];
            if let Some(mtu) = mtu_text {
                options.push(("mtu".to_owned(), mtu));
            }
            let stub = entries.iter().position(|entry| {
                entry.transport == "SSU2"
                    && entry
                        .options
                        .iter()
                        .find(|(key, _)| key == "s")
                        .is_some_and(|(_, value)| value == &s_b64)
                    && !entry.options.iter().any(|(key, _)| key == "host")
            });
            if let Some(index) = stub {
                entries[index].cost = 3;
                entries[index].expires = Timestamp::from_millis(0);
                entries[index].options = options;
            } else {
                entries.push(NatAddressEntry {
                    cost: 3,
                    expires: Timestamp::from_millis(0),
                    transport: "SSU2".to_owned(),
                    options,
                });
            }
            changed = true;
        }
        if !changed {
            return Ok(false);
        }
        let mut property_owned: Vec<(String, String)> = info
            .options()
            .iter()
            .filter(|(key, _)| !matches!(**key, "netId" | "caps"))
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        if !property_owned
            .iter()
            .any(|(key, _)| key == "router.version")
        {
            property_owned.push(("router.version".to_owned(), "0.9.71".to_owned()));
        }
        let built_options: Vec<Options<'_>> = entries
            .iter()
            .map(|entry| {
                entry
                    .options
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str()))
                    .collect()
            })
            .collect();
        let builds: Vec<BuildAddress<'_>> = entries
            .iter()
            .zip(built_options.iter())
            .map(|(entry, options)| BuildAddress {
                cost: entry.cost,
                expires: entry.expires,
                transport: entry.transport.as_str(),
                options: options.clone(),
            })
            .collect();
        let properties: Options<'_> = property_owned
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        let published = info.published();
        let timestamp = if wall > published {
            wall
        } else {
            Timestamp::from_millis(published.millis().saturating_add(1))
        };
        match self
            .engine
            .update_descriptor(&builds, &properties, timestamp)
        {
            Ok(true) => {}
            Ok(false) => return Ok(false),
            Err(RouterError::InvalidRecord) => return Err(LiveError::Address),
            Err(error) => return Err(error.into()),
        }
        self.local_record = self.engine.descriptor()?.to_vec();
        let peers = self.established_peers();
        let _ = self.publish_router_info(&peers);
        self.last_refresh = Instant::now();
        Ok(true)
    }

    /// Discover the gateway, map the live NTCP2 TCP and SSU2 UDP listener
    /// ports and retain the renewal/cleanup lifecycle on the injected NAT-PMP
    /// transport.
    pub fn enable_nat_pmp(
        &mut self,
        gateway: std::net::Ipv4Addr,
        lifetime_secs: u32,
        mut transport: Box<dyn NatPmpTransport>,
    ) -> Result<(), LiveError> {
        let now_ms = self.wall()?.millis();
        let mut client = NatPmpClient::new();
        client.discover(&mut *transport, gateway, now_ms)?;
        let port = self.listen_addr.port();
        client.add_mapping(
            &mut *transport,
            PortProtocol::Tcp,
            port,
            port,
            lifetime_secs,
            now_ms,
        )?;
        if let Some(ssu2_port) = self.ssu2_listener_addr().map(|address| address.port()) {
            let _ = client.add_mapping(
                &mut *transport,
                PortProtocol::Udp,
                ssu2_port,
                ssu2_port,
                lifetime_secs,
                now_ms,
            );
        }
        let external = client.external_ip();
        self.nat_pmp = Some(NatPmpRuntime {
            client,
            transport,
            last: Instant::now(),
            last_discover: Instant::now(),
        });
        if let Some(address) = external {
            let _ = self.apply_nat_external_ip(address);
        }
        Ok(())
    }

    pub fn enable_nat_pmp_udp(
        &mut self,
        gateway: std::net::Ipv4Addr,
        lifetime_secs: u32,
    ) -> Result<(), LiveError> {
        self.enable_nat_pmp(
            gateway,
            lifetime_secs,
            Box::new(UdpNatPmpTransport::new(Duration::from_secs(1))),
        )
    }

    /// Probe an already-discovered UPnP IGD endpoint, refresh external address,
    /// map the live TCP/UDP listener ports and retain renewal/cleanup state.
    pub fn enable_upnp_discovered(
        &mut self,
        description: &str,
        lease_secs: u32,
    ) -> Result<(), LiveError> {
        use crate::nat::upnp::{TcpUpnpTransport, discover_upnp};
        let (source, packet) = discover_upnp(Duration::from_secs(3))?;
        let IpAddr::V4(gateway) = source else {
            return Err(crate::nat::NatError::NotPrivateGateway.into());
        };
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        socket.connect(std::net::SocketAddr::new(source, 1900))?;
        let internal_client = match socket.local_addr()?.ip() {
            IpAddr::V4(address) if !address.is_unspecified() => address,
            _ => return Err(crate::nat::NatError::InvalidAddress.into()),
        };
        let _ = gateway;
        self.enable_upnp(
            source,
            &packet,
            Box::new(TcpUpnpTransport::new(Duration::from_secs(5))),
            internal_client,
            lease_secs,
            description,
        )
    }

    pub fn enable_upnp(
        &mut self,
        source: IpAddr,
        ssdp: &[u8],
        mut transport: Box<dyn UpnpTransport>,
        internal_client: std::net::Ipv4Addr,
        lease_secs: u32,
        description: &str,
    ) -> Result<(), LiveError> {
        let wall = self.wall()?;
        let max_lease = lease_secs.clamp(1, 604_800);
        let mut manager = UpnpManager::with_max_lease(max_lease)?;
        manager.ingest_ssdp(ssdp, source, wall.millis())?;
        manager.probe(&mut *transport)?;
        let external = manager.refresh_external_ip(&mut *transport, wall.millis())?;
        let port = self.listen_addr.port();
        let spec = MappingSpec {
            external_port: port,
            internal_client,
            internal_port: port,
            protocol: PortProtocol::Tcp,
            description: description.to_owned(),
            lease_secs: max_lease,
        };
        manager.ensure_mapping(&mut *transport, spec, wall.millis())?;
        if let Some(ssu2_port) = self.ssu2_listener_addr().map(|address| address.port()) {
            let spec = MappingSpec {
                external_port: ssu2_port,
                internal_client,
                internal_port: ssu2_port,
                protocol: PortProtocol::Udp,
                description: description.to_owned(),
                lease_secs: max_lease,
            };
            let _ = manager.ensure_mapping(&mut *transport, spec, wall.millis());
        }
        self.upnp = Some(UpnpRuntime {
            manager,
            transport,
            last: Instant::now(),
        });
        let _ = self.apply_nat_external_ip(external);
        Ok(())
    }

    fn nat_tick(&mut self) -> Result<(), LiveError> {
        let now_ms = self.wall()?.millis();
        let mut pmp_external = None;
        if let Some(runtime) = self.nat_pmp.as_mut() {
            if runtime.last.elapsed() >= Duration::from_secs(5) {
                let _ = runtime.client.renew_due(&mut *runtime.transport, now_ms);
                runtime.last = Instant::now();
            }
            if runtime.last_discover.elapsed() >= Duration::from_secs(300) {
                if let Some(gateway) = runtime.client.gateway() {
                    let _ = runtime
                        .client
                        .discover(&mut *runtime.transport, gateway, now_ms);
                }
                runtime.last_discover = Instant::now();
            }
            pmp_external = runtime.client.external_ip();
        }
        if let Some(address) = pmp_external {
            let _ = self.apply_nat_external_ip(address);
        }
        let mut upnp_external = None;
        if let Some(runtime) = self.upnp.as_mut()
            && runtime.last.elapsed() >= Duration::from_secs(5)
        {
            let _ = runtime.manager.renew_due(&mut *runtime.transport, now_ms);
            let _ = runtime
                .manager
                .refresh_external_ip(&mut *runtime.transport, now_ms);
            upnp_external = runtime.manager.external_ip();
            runtime.last = Instant::now();
        }
        if let Some(address) = upnp_external {
            let _ = self.apply_nat_external_ip(address);
        }
        Ok(())
    }

    fn nat_shutdown(&mut self) {
        if let Some(mut runtime) = self.nat_pmp.take() {
            let _ = runtime.client.shutdown(&mut *runtime.transport);
        }
        if let Some(mut runtime) = self.upnp.take() {
            let _ = runtime.manager.shutdown(&mut *runtime.transport);
        }
    }

    pub fn ntp_offset_ms(&self) -> i64 {
        self.ntp_offset_ms
    }
    pub fn peer_time_offset_ms(&self) -> i64 {
        let Ok(wall) = self.clock.wall() else {
            return 0;
        };
        let Ok(mono) = self.clock.monotonic() else {
            return 0;
        };
        self.peer_time
            .as_ref()
            .and_then(|adjuster| adjuster.adjusted(wall, mono).ok())
            .and_then(|adjusted| {
                i64::try_from(adjusted.millis())
                    .ok()
                    .zip(i64::try_from(wall.millis()).ok())
                    .map(|(adjusted, wall)| adjusted - wall)
            })
            .unwrap_or(0)
    }
    fn update_ntp_offset(&mut self, runtime: &mut NtpRuntime) {
        if let (Ok(wall), Ok(adjusted)) =
            (self.clock.wall(), runtime.supervisor.adjusted(&self.clock))
        {
            self.ntp_offset_ms = adjusted.millis().saturating_sub(wall.millis()) as i64;
        }
    }
    fn collect_tunnel_details(&self) -> Vec<TunnelDetail> {
        let Ok(now) = self.mono() else {
            return Vec::new();
        };
        let mut entries = Vec::new();
        let outbound_pools = self
            .outbound_pool
            .iter()
            .chain(self.destination_pools.values().map(|pool| &pool.outbound));
        for pool in outbound_pools {
            for info in pool.active_statuses(now) {
                entries.push(TunnelDetail {
                    direction: "outbound".to_owned(),
                    state: "active".to_owned(),
                    first_hop: hex_bytes(info.first.as_bytes()),
                    hops: info.hops as u32,
                    age_seconds: info.age_micros / 1_000_000,
                    tunnel_id: 0,
                });
            }
            for info in pool.pending_statuses(now) {
                entries.push(TunnelDetail {
                    direction: "outbound".to_owned(),
                    state: "building".to_owned(),
                    first_hop: hex_bytes(info.first.as_bytes()),
                    hops: info.hops as u32,
                    age_seconds: info.age_micros / 1_000_000,
                    tunnel_id: 0,
                });
            }
        }
        let inbound_pools = std::iter::once(&self.inbound_ready).chain(
            self.destination_pools
                .values()
                .map(|pool| &pool.inbound_ready),
        );
        for inbound_ready in inbound_pools {
            for (id, tunnel) in inbound_ready {
                let gateway = tunnel.gateway();
                entries.push(TunnelDetail {
                    direction: "inbound".to_owned(),
                    state: "active".to_owned(),
                    first_hop: hex_bytes(gateway.router.as_bytes()),
                    hops: tunnel.hops() as u32,
                    age_seconds: now.micros().saturating_sub(tunnel.started().micros()) / 1_000_000,
                    tunnel_id: id.value(),
                });
            }
        }
        let inbound_pending = std::iter::once(&self.inbound_pending).chain(
            self.destination_pools
                .values()
                .map(|pool| &pool.inbound_pending),
        );
        for pending_map in inbound_pending {
            for pending in pending_map.values() {
                let gateway = pending.gateway();
                entries.push(TunnelDetail {
                    direction: "inbound".to_owned(),
                    state: "building".to_owned(),
                    first_hop: hex_bytes(gateway.router.as_bytes()),
                    hops: pending.hops() as u32,
                    age_seconds: now.micros().saturating_sub(pending.started().micros())
                        / 1_000_000,
                    tunnel_id: gateway.tunnel.value(),
                });
            }
        }
        entries.sort_by(|a, b| {
            (&a.direction, &a.state, &a.first_hop, a.tunnel_id).cmp(&(
                &b.direction,
                &b.state,
                &b.first_hop,
                b.tunnel_id,
            ))
        });
        entries
    }

    fn disconnect_peer_sessions(&mut self, peer: RouterHash) -> usize {
        let mut removed = 0usize;
        if let Some(&id) = self.by_peer.get(&peer)
            && let Some(connection) = self.connections.remove(&id)
        {
            self.close_connection(connection);
            removed += 1;
        }
        if self.ssu2_disconnect_peer(&peer) {
            removed += 1;
        }
        removed
    }

    fn connect_peer_by_hash(&mut self, peer: RouterHash) -> Result<String, String> {
        let short = hex_bytes(peer.as_bytes());
        if !self.is_trusted_router(&peer) {
            return Err("peer is not in trust.routers".to_owned());
        }
        if self.by_peer.contains_key(&peer) || self.ssu2_handle(&peer).is_some() {
            return Err(format!("peer {} is already connected", &short[..12]));
        }
        let wall = self
            .wall()
            .map_err(|_| "wall clock unavailable".to_owned())?;
        let raw = self
            .engine
            .get_router(peer, wall)
            .map_err(|_| "NetDb lookup failed".to_owned())?
            .ok_or_else(|| format!("peer {} RouterInfo is not in NetDb", &short[..12]))?;
        let info = RouterInfo::parse(&raw).map_err(|_| "invalid stored RouterInfo".to_owned())?;
        let ntcp_target = info.addresses().iter().find_map(|address| {
            if address.transport != Transport::Ntcp2 {
                return None;
            }
            address
                .check_with_reserved_policy(wall, self.config.reservedrange)
                .ok()
                .and_then(|checked| checked.endpoint)
        });
        if let Some(target) = ntcp_target {
            let connected = self
                .connect(raw, target)
                .map_err(|_| "NTCP2 connect failed".to_owned())?;
            return Ok(format!(
                "connecting to {} over NTCP2 at {target}",
                hex_bytes(connected.as_bytes())
            ));
        }
        if self.ssu2.is_some() {
            let ssu2_target = info.addresses().iter().find_map(|address| {
                if address.transport != Transport::Ssu2 {
                    return None;
                }
                address
                    .check_with_reserved_policy(wall, self.config.reservedrange)
                    .ok()
                    .and_then(|checked| checked.endpoint)
            });
            if let Some(target) = ssu2_target {
                let connected = self
                    .connect_ssu2(raw, target)
                    .map_err(|_| "SSU2 connect failed".to_owned())?;
                return Ok(format!(
                    "connecting to {} over SSU2 at {target}",
                    hex_bytes(connected.as_bytes())
                ));
            }
        }
        Err(format!(
            "peer {} has no usable public address",
            &short[..12]
        ))
    }

    fn apply_reseed_action(&mut self, action: ReseedAction) -> Result<String, String> {
        match action {
            ReseedAction::Import { path } => {
                let certs = self
                    .settings
                    .certs_dir
                    .clone()
                    .or_else(|| self.config.certs_dir.clone());
                let path = std::path::Path::new(&path);
                let metadata = std::fs::symlink_metadata(path)
                    .map_err(|_| "cannot read reseed SU3 file".to_owned())?;
                if !metadata.file_type().is_file() || metadata.len() > 129 * 1024 * 1024 {
                    return Err("invalid or oversized reseed SU3 file".to_owned());
                }
                let bytes =
                    std::fs::read(path).map_err(|_| "cannot read reseed SU3 file".to_owned())?;
                let trust = TrustStore::load_directory_or_bundled(certs.as_deref())
                    .map_err(|_| "invalid reseed certificate directory".to_owned())?;
                let count = self
                    .import_su3(&bytes, &trust, &ReseedLimits::default())
                    .map_err(|error| format!("reseed import failed: {error}"))?;
                Ok(format!(
                    "reseed imported {count} router{}",
                    if count == 1 { "" } else { "s" }
                ))
            }
        }
    }

    fn apply_lookup_action(&mut self, action: LookupAction) -> Result<String, String> {
        match action {
            LookupAction::Router { key } => {
                let hash = parse_hex_router(&key).ok_or("Invalid router key")?;
                self.lookup_router(hash)
                    .map_err(|error| format!("RouterInfo lookup failed: {error:?}"))?;
                Ok(format!("RouterInfo lookup started for {}", &key[..12]))
            }
            LookupAction::LeaseSet { key } => {
                let hash = parse_hex_router(&key).ok_or("Invalid LeaseSet key")?;
                let target = Hash32::from_bytes(*hash.as_bytes());
                self.lookup_leaseset(target)
                    .map_err(|error| format!("LeaseSet lookup failed: {error:?}"))?;
                Ok(format!("LeaseSet lookup started for {}", &key[..12]))
            }
        }
    }

    fn apply_peer_action(&mut self, action: PeerAction) -> Result<String, String> {
        match action {
            PeerAction::Disconnect { router } => {
                let peer = parse_hex_router(&router).ok_or("Invalid router hash")?;
                let removed = self.disconnect_peer_sessions(peer);
                if removed == 0 {
                    return Err(format!("peer {} is not connected", &router[..12]));
                }
                Ok(format!(
                    "disconnected peer {} ({} session{})",
                    &router[..12],
                    removed,
                    if removed == 1 { "" } else { "s" }
                ))
            }
            PeerAction::Connect { router } => {
                let peer = parse_hex_router(&router).ok_or("Invalid router hash")?;
                self.connect_peer_by_hash(peer)
            }
            PeerAction::Reconnect { router } => {
                let peer = parse_hex_router(&router).ok_or("Invalid router hash")?;
                let _ = self.disconnect_peer_sessions(peer);
                self.connect_peer_by_hash(peer)
                    .map(|message| format!("reconnect: {message}"))
            }
        }
    }

    fn apply_tunnel_action(&mut self, action: TunnelAction) -> Result<String, String> {
        match action {
            TunnelAction::Rebuild => {
                let quantity = self.settings.tunnel_quantity;
                let hops = self.settings.tunnel_hops;
                if let Some(mut old) = self.outbound_pool.take() {
                    old.shutdown();
                }
                if quantity > 0 {
                    self.outbound_pool = Some(
                        Pool::new(self.identity(), quantity, hops)
                            .map_err(|_| "cannot rebuild outbound pool".to_owned())?,
                    );
                }
                self.inbound_ready.clear();
                self.inbound_pending.clear();
                self.inbound_next_attempt = Instant::now();
                Ok("tunnel pools rebuilt".to_owned())
            }
        }
    }

    fn resolve_local_destination(&self, requested: &str) -> Option<Hash32> {
        for hash in self.local_destinations.keys() {
            if b32_destination(*hash).ok().as_deref() == Some(requested) {
                return Some(*hash);
            }
            let destination = DestinationHash::from_bytes(*hash.as_bytes());
            if self
                .address_book
                .local()
                .iter()
                .any(|(name, value)| *value == destination && name.eq_ignore_ascii_case(requested))
            {
                return Some(*hash);
            }
            if self
                .local_destinations
                .get(hash)
                .and_then(|local| local.nickname.as_deref())
                .is_some_and(|name| name.eq_ignore_ascii_case(requested))
            {
                return Some(*hash);
            }
        }
        None
    }

    fn destination_in_use(&self, hash: Hash32) -> bool {
        if self
            .streams
            .values()
            .any(|stream| stream.destination == hash)
        {
            return true;
        }
        let fixed = [
            self.socks_listener.as_ref(),
            self.http_listener.as_ref(),
            self.sam_listener.as_ref(),
            self.i2cp_listener.as_ref(),
        ];
        if fixed
            .into_iter()
            .flatten()
            .any(|listener| listener.local_destination == hash)
        {
            return true;
        }
        if self
            .tcp_forwards
            .values()
            .any(|forward| forward.local_destination == hash)
            || self
                .bob_destinations
                .values()
                .any(|destination| destination.hash == hash)
            || self
                .torrent_tunnels
                .iter()
                .any(|tunnel| tunnel.local_destination == hash)
        {
            return true;
        }
        if self
            .udp_listeners
            .values()
            .any(|listener| listener.local_destination == hash)
        {
            return true;
        }
        if self
            .sam_udp
            .as_ref()
            .is_some_and(|listener| listener.local_destination == hash)
        {
            return true;
        }
        self.stopped_services
            .values()
            .any(|spec| spec.local_destination == hash)
    }

    fn apply_destination_action(&mut self, action: DestinationAction) -> Result<String, String> {
        match action {
            DestinationAction::Create => {
                let hash = self
                    .create_local_destination()
                    .map_err(|_| "cannot create local destination".to_owned())?;
                let b32 =
                    b32_destination(hash).map_err(|_| "address encoding failed".to_owned())?;
                Ok(format!("local destination created: {b32}"))
            }
            DestinationAction::Import { path } => {
                let path = std::path::Path::new(&path);
                let metadata = std::fs::symlink_metadata(path)
                    .map_err(|_| "cannot read destination key file".to_owned())?;
                if !metadata.file_type().is_file() || metadata.len() > 4096 {
                    return Err("invalid destination key file".to_owned());
                }
                let raw = Zeroizing::new(
                    std::fs::read(path)
                        .map_err(|_| "cannot read destination key file".to_owned())?,
                );
                let mut decoded = Zeroizing::new([0u8; PrivateKeys::SERIALIZED_LEN]);
                if raw.len() == PrivateKeys::SERIALIZED_LEN {
                    decoded.copy_from_slice(&raw);
                } else {
                    let text = std::str::from_utf8(&raw)
                        .map_err(|_| "invalid destination key file".to_owned())?
                        .trim();
                    let written = base64_decode(
                        text.as_bytes(),
                        &mut decoded[..],
                        Limits {
                            input: text.len(),
                            output: PrivateKeys::SERIALIZED_LEN,
                        },
                    )
                    .map_err(|_| "invalid destination key file".to_owned())?;
                    if written != PrivateKeys::SERIALIZED_LEN {
                        return Err("invalid destination key file".to_owned());
                    }
                }
                let keys = PrivateKeys::from_bytes(KeyRole::Destination, &decoded[..])
                    .map_err(|_| "unsupported or invalid destination private key".to_owned())?;
                let hash = self
                    .import_local_destination(keys)
                    .map_err(|_| "destination already exists".to_owned())?;
                let b32 =
                    b32_destination(hash).map_err(|_| "address encoding failed".to_owned())?;
                Ok(format!("imported destination {b32}"))
            }
            DestinationAction::Withdraw { destination } => {
                let hash = self
                    .resolve_local_destination(&destination)
                    .ok_or_else(|| "destination not found".to_owned())?;
                let peers = self.established_peers();
                let sent = self
                    .withdraw_local_leaseset(hash, &peers)
                    .map_err(|_| "LeaseSet withdrawal failed".to_owned())?;
                Ok(format!(
                    "LeaseSet withdrawal for {destination} sent to {sent} peer{}",
                    if sent == 1 { "" } else { "s" }
                ))
            }
            DestinationAction::Publish { destination } => {
                let hash = self
                    .resolve_local_destination(&destination)
                    .ok_or_else(|| "destination not found".to_owned())?;
                let peers = self.established_peers();
                let sent = self
                    .publish_local_leaseset(hash, &peers)
                    .map_err(|_| "LeaseSet publication failed".to_owned())?;
                Ok(format!(
                    "LeaseSet for {destination} published to {sent} peer{}",
                    if sent == 1 { "" } else { "s" }
                ))
            }
            DestinationAction::Remove { destination } => {
                let hash = self
                    .resolve_local_destination(&destination)
                    .ok_or_else(|| "destination not found".to_owned())?;
                if self.destination_in_use(hash) {
                    return Err("destination is in use by streams or services".to_owned());
                }
                let local = self
                    .local_destinations
                    .remove(&hash)
                    .ok_or_else(|| "destination not found".to_owned())?;
                if self.save_local_destinations().is_err() {
                    self.local_destinations.insert(hash, local);
                    return Err("cannot save destination store".to_owned());
                }
                self.destination_pools.remove(&hash);
                self.stream_policies.remove(&hash);
                self.leaseset_published.remove(&hash);
                self.leaseset_withdrawn.remove(&hash);
                self.destination_pending.remove(&hash);
                self.destination_replies
                    .retain(|(local, _), _| *local != hash);
                self.destination_handshake_payloads
                    .retain(|(local, _, _, _), _| *local != hash);
                self.destination_sessions
                    .retain(|(local, _), _| *local != hash);
                self.destination_session_runtime
                    .retain(|(local, _), _| *local != hash);
                self.stream_admissions.remove(&hash);
                let removed = self
                    .address_book
                    .remove_local_hash(&DestinationHash::from_bytes(*hash.as_bytes()));
                if removed > 0
                    && self.config.persist_addressbook
                    && self.save_address_book().is_err()
                {
                    return Err("cannot save address book".to_owned());
                }
                Ok(format!(
                    "local destination {destination} removed ({removed} alias{})",
                    if removed == 1 { "" } else { "es" }
                ))
            }
        }
    }

    fn fixed_service_name(kind: &str) -> Option<&'static str> {
        match kind {
            "socks" => Some("SOCKS"),
            "http" => Some("HTTP proxy"),
            "sam" => Some("SAM"),
            "i2cp" => Some("I2CP"),
            "sam-udp" => Some("SAM UDP"),
            _ => None,
        }
    }

    fn build_stopped_service(
        &mut self,
        kind: &str,
        name: &str,
        listen: &str,
        target: &str,
        target_port: u16,
        max_connections: u16,
        allowed_peers: Vec<DestinationHash>,
        requested_local: Option<&str>,
        local_override: Option<Hash32>,
    ) -> Result<StoppedService, String> {
        if max_connections > 64 {
            return Err("max connections must be 0..64".to_owned());
        }
        if max_connections != 0 && !matches!(kind, "tcp-client" | "tcp-server") {
            return Err("max connections requires tcp-client or tcp-server".to_owned());
        }
        if !allowed_peers.is_empty() && kind != "tcp-server" {
            return Err("allowed peers requires tcp-server".to_owned());
        }
        let tcp_connections = if max_connections == 0 {
            16
        } else {
            usize::from(max_connections)
        };
        let listen: SocketAddr = listen
            .parse()
            .map_err(|_| "invalid listen address".to_owned())?;
        let local_destination = if let Some(requested) = requested_local {
            self.resolve_local_destination(requested)
                .ok_or_else(|| "local destination not found".to_owned())?
        } else {
            match local_override {
                Some(destination) => {
                    if !self.local_destinations.contains_key(&destination) {
                        return Err("local destination unavailable".to_owned());
                    }
                    destination
                }
                None => self
                    .ensure_local_destination()
                    .map_err(|_| "local destination unavailable".to_owned())?,
            }
        };
        if let Some(canonical) = Self::fixed_service_name(kind) {
            return Ok(StoppedService {
                kind: kind.to_owned(),
                name: canonical.to_owned(),
                listen,
                local_destination,
                destination: None,
                target_port: 0,
                local_target: None,
                acl: "local service".to_owned(),
                max_connections: 0,
                allowed_peers: Vec::new(),
            });
        }
        match kind {
            "tcp-client" => {
                let hash = self
                    .resolve_endpoint_destination(target)
                    .ok_or_else(|| "invalid destination target".to_owned())?;
                let name = if name.is_empty() {
                    format!("tcp-client-{}", listen.port())
                } else {
                    name.to_owned()
                };
                Ok(StoppedService {
                    kind: kind.to_owned(),
                    name,
                    listen,
                    local_destination,
                    destination: Some(hash),
                    target_port,
                    local_target: None,
                    acl: "open".to_owned(),
                    max_connections: tcp_connections,
                    allowed_peers: Vec::new(),
                })
            }
            "tcp-server" => {
                let target_addr = if let Ok(addr) = target.parse::<SocketAddr>() {
                    SocketAddr::new(addr.ip(), target_port)
                } else {
                    let ip: IpAddr = target
                        .parse()
                        .map_err(|_| "invalid local target address".to_owned())?;
                    SocketAddr::new(ip, target_port)
                };
                let name = if name.is_empty() {
                    format!("tcp-server-{}", listen.port())
                } else {
                    name.to_owned()
                };
                Ok(StoppedService {
                    kind: kind.to_owned(),
                    name,
                    listen,
                    local_destination,
                    destination: None,
                    target_port,
                    local_target: Some(target_addr),
                    acl: acl_summary(&allowed_peers),
                    max_connections: tcp_connections,
                    allowed_peers,
                })
            }
            "udp" => {
                let hash = self
                    .resolve_endpoint_destination(target)
                    .ok_or_else(|| "invalid destination target".to_owned())?;
                let name = if name.is_empty() {
                    format!("udp-{}", listen.port())
                } else {
                    name.to_owned()
                };
                Ok(StoppedService {
                    kind: kind.to_owned(),
                    name,
                    listen,
                    local_destination,
                    destination: Some(hash),
                    target_port,
                    local_target: None,
                    acl: "open".to_owned(),
                    max_connections: 0,
                    allowed_peers: Vec::new(),
                })
            }
            _ => Err("unsupported service kind".to_owned()),
        }
    }

    fn activate_service(&mut self, spec: &StoppedService) -> Result<String, String> {
        if !self
            .local_destinations
            .contains_key(&spec.local_destination)
        {
            return Err("local destination unavailable".to_owned());
        }
        let local = spec.local_destination;
        match spec.kind.as_str() {
            "socks" => {
                let addr = self
                    .enable_socks_proxy(spec.listen, local)
                    .map_err(|_| "cannot bind SOCKS listener".to_owned())?;
                Ok(format!("SOCKS listener active at {addr}"))
            }
            "http" => {
                let addr = self
                    .enable_http_proxy(spec.listen, local)
                    .map_err(|_| "cannot bind HTTP proxy listener".to_owned())?;
                Ok(format!("HTTP proxy listener active at {addr}"))
            }
            "sam" => {
                let addr = self
                    .enable_sam(spec.listen, local)
                    .map_err(|_| "cannot bind SAM listener".to_owned())?;
                Ok(format!("SAM listener active at {addr}"))
            }
            "i2cp" => {
                let addr = self
                    .enable_i2cp(spec.listen, local)
                    .map_err(|_| "cannot bind I2CP listener".to_owned())?;
                Ok(format!("I2CP listener active at {addr}"))
            }
            "sam-udp" => {
                if self.sam_udp.is_some() {
                    return Err("SAM UDP already running".to_owned());
                }
                let addr = self
                    .enable_sam_udp(spec.listen, local)
                    .map_err(|_| "cannot bind SAM UDP listener".to_owned())?;
                Ok(format!("SAM UDP listener active at {addr}"))
            }
            "tcp-client" => {
                let target = spec
                    .destination
                    .ok_or_else(|| "destination target missing".to_owned())?;
                let addr = self
                    .enable_tcp_client_forwarder_with_limit(
                        &spec.name,
                        spec.listen,
                        local,
                        target,
                        spec.target_port,
                        spec.max_connections,
                    )
                    .map_err(|_| "cannot create TCP client forwarder".to_owned())?;
                Ok(format!(
                    "TCP client forwarder {} active at {addr}",
                    spec.name
                ))
            }
            "tcp-server" => {
                let target = spec
                    .local_target
                    .ok_or_else(|| "local target missing".to_owned())?;
                let addr = self
                    .enable_tcp_server_forwarder_with_options(
                        &spec.name,
                        spec.listen,
                        local,
                        target,
                        spec.max_connections,
                        (!spec.allowed_peers.is_empty()).then(|| spec.allowed_peers.clone()),
                    )
                    .map_err(|_| "cannot create TCP server forwarder".to_owned())?;
                Ok(format!(
                    "TCP server forwarder {} active on {addr}",
                    spec.name
                ))
            }
            "udp" => {
                let target = spec
                    .destination
                    .ok_or_else(|| "destination target missing".to_owned())?;
                let addr = self
                    .enable_udp_forwarder_named(
                        &spec.name,
                        spec.listen,
                        local,
                        target,
                        spec.target_port,
                    )
                    .map_err(|_| "cannot create UDP forwarder".to_owned())?;
                Ok(format!("UDP forwarder {} active at {addr}", spec.name))
            }
            _ => Err("unsupported service kind".to_owned()),
        }
    }

    fn deactivate_service(&mut self, kind: &str, name: &str) -> Result<StoppedService, String> {
        if let Some(canonical) = Self::fixed_service_name(kind) {
            if !name.is_empty() && !name.eq_ignore_ascii_case(canonical) {
                return Err("service name mismatch".to_owned());
            }
            if kind == "sam-udp" {
                let Some(mut service) = self.sam_udp.take() else {
                    return Err("SAM UDP service is not running".to_owned());
                };
                let listen = service
                    .socket
                    .local_addr()
                    .map_err(|_| "listener address unavailable".to_owned())?;
                let _ = self.poll.registry().deregister(&mut service.socket);
                return Ok(StoppedService {
                    kind: "sam-udp".to_owned(),
                    name: canonical.to_owned(),
                    listen,
                    local_destination: service.local_destination,
                    destination: None,
                    target_port: 0,
                    local_target: None,
                    acl: "local service".to_owned(),
                    max_connections: 0,
                    allowed_peers: Vec::new(),
                });
            }
            let mut service = match kind {
                "socks" => self.socks_listener.take(),
                "http" => self.http_listener.take(),
                "sam" => self.sam_listener.take(),
                "i2cp" => self.i2cp_listener.take(),
                _ => None,
            }
            .ok_or_else(|| "fixed service is not running".to_owned())?;
            let listen = service
                .listener
                .local_addr()
                .map_err(|_| "listener address unavailable".to_owned())?;
            let local_destination = service.local_destination;
            let _ = self.poll.registry().deregister(&mut service.listener);
            return Ok(StoppedService {
                kind: kind.to_owned(),
                name: canonical.to_owned(),
                listen,
                local_destination,
                destination: None,
                target_port: 0,
                local_target: None,
                acl: "local service".to_owned(),
                max_connections: 0,
                allowed_peers: Vec::new(),
            });
        }
        match kind {
            "tcp-client" | "tcp-server" => {
                if name.is_empty() {
                    return Err("service name is required".to_owned());
                }
                let id = self.tcp_forwards.iter().find_map(|(id, forward)| {
                    let kind_matches = matches!(
                        (&forward.target, kind),
                        (TcpForwardTarget::Destination { .. }, "tcp-client")
                            | (
                                TcpForwardTarget::Local(_)
                                    | TcpForwardTarget::BobInbound
                                    | TcpForwardTarget::BobServer { .. },
                                "tcp-server"
                            )
                    );
                    let config = self.tcp_forwarder.forward(*id)?;
                    (kind_matches && config.name == name).then_some(*id)
                });
                let Some(id) = id else {
                    return Err("TCP forwarder not found".to_owned());
                };
                let config = self
                    .tcp_forwarder
                    .forward(id)
                    .cloned()
                    .ok_or_else(|| "TCP forwarder not found".to_owned())?;
                let mut service = self
                    .tcp_forwards
                    .remove(&id)
                    .ok_or_else(|| "TCP forwarder not found".to_owned())?;
                if let Some(mut listener) = service.listener.take() {
                    let _ = self.poll.registry().deregister(&mut listener);
                }
                self.tcp_forwarder.remove(id);
                let (destination, target_port, local_target) = match config.target {
                    ghosts_i2p_client::tcp_tunnel::Target::Destination { hash, port } => {
                        (Some(Hash32::from_bytes(*hash.as_bytes())), port, None)
                    }
                    ghosts_i2p_client::tcp_tunnel::Target::Local(addr) => (None, 0, Some(addr)),
                };
                let allowed_peers = config.allowed_peers.unwrap_or_default();
                let acl = acl_summary(&allowed_peers);
                Ok(StoppedService {
                    kind: kind.to_owned(),
                    name: config.name,
                    listen: config.listen,
                    local_destination: service.local_destination,
                    destination,
                    target_port,
                    local_target,
                    acl,
                    max_connections: config.max_connections,
                    allowed_peers,
                })
            }
            "udp" => {
                if name.is_empty() {
                    return Err("service name is required".to_owned());
                }
                let id = self
                    .udp_listeners
                    .iter()
                    .find_map(|(id, listener)| {
                        (listener.name == name || format!("UDP forward {id}") == name)
                            .then_some(*id)
                    })
                    .ok_or_else(|| "UDP forwarder not found".to_owned())?;
                let mut service = self
                    .udp_listeners
                    .remove(&id)
                    .ok_or_else(|| "UDP forwarder not found".to_owned())?;
                let _ = self.poll.registry().deregister(&mut service.socket);
                self.udp_forwarder.remove_listener(id);
                Ok(StoppedService {
                    kind: "udp".to_owned(),
                    name: service.name,
                    listen: service.local_addr,
                    local_destination: service.local_destination,
                    destination: Some(service.target),
                    target_port: service.target_port,
                    local_target: None,
                    acl: "open".to_owned(),
                    max_connections: 0,
                    allowed_peers: Vec::new(),
                })
            }
            _ => Err("unsupported service kind".to_owned()),
        }
    }

    fn find_stopped_service_key(&self, kind: &str, name: &str) -> Option<(String, String)> {
        self.stopped_services
            .keys()
            .find(|(stored_kind, stored_name)| {
                stored_kind == kind && (name.is_empty() || stored_name.eq_ignore_ascii_case(name))
            })
            .cloned()
    }

    fn apply_service_action(&mut self, action: ServiceAction) -> Result<String, String> {
        match action {
            ServiceAction::Add {
                kind,
                name,
                listen,
                target,
                target_port,
                max_connections,
                allowed_peers,
                local_destination,
            } => {
                let allowed_peers = match allowed_peers {
                    Some(peers) => decode_allowed_peers(&peers)?,
                    None => Vec::new(),
                };
                let spec = self.build_stopped_service(
                    &kind,
                    &name,
                    &listen,
                    &target,
                    target_port,
                    max_connections,
                    allowed_peers,
                    local_destination.as_deref(),
                    None,
                )?;
                self.activate_service(&spec)
            }
            ServiceAction::Remove { kind, name } => {
                if let Ok(spec) = self.deactivate_service(&kind, &name) {
                    return Ok(format!("service {} removed", spec.name));
                }
                let key = self
                    .find_stopped_service_key(&kind, &name)
                    .ok_or_else(|| "service not found".to_owned())?;
                let spec = self
                    .stopped_services
                    .remove(&key)
                    .ok_or_else(|| "service not found".to_owned())?;
                Ok(format!("stopped service {} removed", spec.name))
            }
            ServiceAction::Stop { kind, name } => {
                let spec = self.deactivate_service(&kind, &name)?;
                let key = (spec.kind.clone(), spec.name.clone());
                if self.stopped_services.contains_key(&key) {
                    let _ = self.activate_service(&spec);
                    return Err("a stopped service with that name already exists".to_owned());
                }
                let label = spec.name.clone();
                self.stopped_services.insert(key, spec);
                Ok(format!("service {label} stopped"))
            }
            ServiceAction::Start { kind, name } => {
                let key = self
                    .find_stopped_service_key(&kind, &name)
                    .ok_or_else(|| "service is not stopped".to_owned())?;
                let spec = self
                    .stopped_services
                    .remove(&key)
                    .ok_or_else(|| "service is not stopped".to_owned())?;
                match self.activate_service(&spec) {
                    Ok(message) => Ok(message),
                    Err(error) => {
                        self.stopped_services.insert(key, spec);
                        Err(error)
                    }
                }
            }
            ServiceAction::Update {
                kind,
                name,
                listen,
                target,
                target_port,
                max_connections,
                allowed_peers,
                local_destination,
            } => {
                if name.is_empty() {
                    return Err("service name is required".to_owned());
                }
                if let Ok(old) = self.deactivate_service(&kind, &name) {
                    let allowed_peers = match allowed_peers {
                        Some(peers) => match decode_allowed_peers(&peers) {
                            Ok(peers) => peers,
                            Err(error) => {
                                let _ = self.activate_service(&old);
                                return Err(error);
                            }
                        },
                        None => old.allowed_peers.clone(),
                    };
                    let new = self.build_stopped_service(
                        &kind,
                        &old.name,
                        &listen,
                        &target,
                        target_port,
                        max_connections,
                        allowed_peers,
                        local_destination.as_deref(),
                        Some(old.local_destination),
                    );
                    let new = match new {
                        Ok(spec) => spec,
                        Err(error) => {
                            let _ = self.activate_service(&old);
                            return Err(error);
                        }
                    };
                    match self.activate_service(&new) {
                        Ok(message) => Ok(format!("service {} updated: {message}", old.name)),
                        Err(error) => {
                            let _ = self.activate_service(&old);
                            Err(error)
                        }
                    }
                } else {
                    let key = self
                        .find_stopped_service_key(&kind, &name)
                        .ok_or_else(|| "service not found".to_owned())?;
                    let old = self
                        .stopped_services
                        .remove(&key)
                        .ok_or_else(|| "service not found".to_owned())?;
                    let allowed_peers = match allowed_peers {
                        Some(peers) => match decode_allowed_peers(&peers) {
                            Ok(peers) => peers,
                            Err(error) => {
                                self.stopped_services.insert(key, old);
                                return Err(error);
                            }
                        },
                        None => old.allowed_peers.clone(),
                    };
                    let new = self.build_stopped_service(
                        &kind,
                        &old.name,
                        &listen,
                        &target,
                        target_port,
                        max_connections,
                        allowed_peers,
                        local_destination.as_deref(),
                        Some(old.local_destination),
                    );
                    let new = match new {
                        Ok(spec) => spec,
                        Err(error) => {
                            self.stopped_services.insert(key, old);
                            return Err(error);
                        }
                    };
                    match self.activate_service(&new) {
                        Ok(message) => Ok(format!("service {} updated: {message}", old.name)),
                        Err(error) => {
                            self.stopped_services.insert(key, old);
                            Err(error)
                        }
                    }
                }
            }
        }
    }

    fn reload_config_from_file(&mut self) -> Result<(), String> {
        let path = self
            .config_path
            .clone()
            .ok_or_else(|| "no config file configured".to_owned())?;
        let metadata =
            std::fs::metadata(&path).map_err(|_| "cannot read config file".to_owned())?;
        if metadata.len() > 65_536 {
            return Err("config file too large".to_owned());
        }
        let text =
            std::fs::read_to_string(&path).map_err(|_| "cannot read config file".to_owned())?;
        let next = RouterConfig::load(&text, &[], ghosts_i2p_core::config::ParseLimits::default())
            .map_err(|_| "invalid configuration".to_owned())?;
        self.apply_next_config(next)
    }

    fn apply_next_config(&mut self, next: RouterConfig) -> Result<(), String> {
        if next.reload_requires_restart(&self.config) {
            return Err("configuration change requires restart".to_owned());
        }
        let mut next_ntp =
            build_ntp_runtime(&next).map_err(|_| "NTP configuration failed".to_owned())?;
        let transit_active = self.settings.accept_transit && !next.notransit && next.share > 0;
        let rebuild_transit = transit_active
            && (self.transit.is_none()
                || next.max_transit_tunnels != self.config.max_transit_tunnels);
        let mut new_transit = None;
        if rebuild_transit {
            let mono = self.mono().map_err(|_| "clock unavailable".to_owned())?;
            new_transit = Some(
                build_transit(self.identity(), &next, mono)
                    .map_err(|_| "transit configuration failed".to_owned())?,
            );
        }
        let old_kbps = bandwidth_kbps(&self.config);
        let new_kbps = bandwidth_kbps(&next);
        let bandwidth_changed = next.bandwidth != self.config.bandwidth;
        let mono = self.mono().map_err(|_| "clock unavailable".to_owned())?;
        let mut caps_changed = false;
        if bandwidth_changed {
            self.engine
                .set_bandwidth_limit(new_kbps, mono)
                .map_err(|_| "bandwidth update failed".to_owned())?;
            let wall = self.wall().map_err(|_| "clock unavailable".to_owned())?;
            match self.engine.set_bandwidth_cap(next.bandwidth, wall) {
                Ok(changed) => {
                    caps_changed = changed;
                    if changed {
                        self.local_record = self
                            .engine
                            .descriptor()
                            .map_err(|_| "bandwidth capability update failed".to_owned())?
                            .to_vec();
                    }
                }
                Err(_) => {
                    let _ = self.engine.set_bandwidth_limit(old_kbps, mono);
                    return Err("bandwidth capability update failed".to_owned());
                }
            }
        }
        if let Some(runtime) = next_ntp.as_mut()
            && self
                .poll
                .registry()
                .register(&mut runtime.socket, TOKEN_NTP_UDP, Interest::READABLE)
                .is_err()
        {
            if bandwidth_changed {
                let _ = self.engine.set_bandwidth_limit(old_kbps, mono);
                if caps_changed
                    && let Ok(wall) = self.wall()
                    && self
                        .engine
                        .set_bandwidth_cap(self.config.bandwidth, wall)
                        .is_ok()
                    && let Ok(descriptor) = self.engine.descriptor()
                {
                    self.local_record = descriptor.to_vec();
                }
            }
            return Err("NTP runtime update failed".to_owned());
        }
        if let Some(mut old) = self.ntp.take() {
            let _ = self.poll.registry().deregister(&mut old.socket);
        }
        self.ntp = next_ntp;
        if self.ntp.is_none() {
            self.ntp_offset_ms = 0;
        }
        if !transit_active {
            if let Some(mut old) = self.transit.take() {
                old.drain();
            }
        } else if rebuild_transit {
            if let Some(mut old) = self.transit.take() {
                old.drain();
            }
            self.transit = new_transit;
        }
        self.settings.cache_save_interval =
            Duration::from_secs(u64::from(next.persist_netdb_interval_seconds));
        self.config = next;
        if caps_changed {
            let peers = self.established_peers();
            let _ = self.publish_router_info(&peers);
        }
        Ok(())
    }

    fn config_proposal_to_config(&self, proposal: ConfigProposal) -> Result<RouterConfig, String> {
        let mut next = self.config.clone();
        next.log_level = match proposal.log_level.as_str() {
            "debug" => ghosts_i2p_core::config::LogLevel::Debug,
            "info" => ghosts_i2p_core::config::LogLevel::Info,
            "warn" => ghosts_i2p_core::config::LogLevel::Warn,
            "error" => ghosts_i2p_core::config::LogLevel::Error,
            "critical" => ghosts_i2p_core::config::LogLevel::Critical,
            "none" => ghosts_i2p_core::config::LogLevel::None,
            _ => return Err("invalid log level".to_owned()),
        };
        if !(1..=1_000_000).contains(&proposal.bandwidth_kbps) {
            return Err("invalid bandwidth limit".to_owned());
        }
        next.bandwidth = ghosts_i2p_core::config::Bandwidth::Limited(
            proposal.bandwidth_kbps.min(u64::from(u32::MAX)) as u32,
        );
        if proposal.share > 100 {
            return Err("invalid transit share".to_owned());
        }
        next.share = proposal.share;
        if !(1..=8760).contains(&proposal.ntp_interval_hours) {
            return Err("invalid NTP interval".to_owned());
        }
        next.ntp_enabled = proposal.ntp_enabled;
        next.ntp_interval_hours = proposal.ntp_interval_hours;
        if proposal.ntp_servers.len() > 16 {
            return Err("too many NTP servers".to_owned());
        }
        for server in &proposal.ntp_servers {
            if server.is_empty()
                || server.len() > 253
                || !server
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".:-[]".contains(&byte))
            {
                return Err("invalid NTP server".to_owned());
            }
        }
        if next.ntp_enabled && proposal.ntp_servers.len() < 3 {
            return Err("NTP requires at least three servers".to_owned());
        }
        next.ntp_servers = proposal.ntp_servers;
        next.persist_profiles = proposal.persist_profiles;
        next.persist_addressbook = proposal.persist_addressbook;
        next.persist_netdb_interval_seconds = proposal.persist_netdb_interval_seconds;
        next.trust_enabled = proposal.trust_enabled;
        next.trust_hidden = proposal.trust_hidden;
        next.family = if proposal.family.is_empty() {
            String::new()
        } else {
            family_names::normalize_name(&proposal.family)
                .map_err(|_| "invalid family name".to_owned())?
        };
        next.trust_family = if proposal.trust_family.is_empty() {
            String::new()
        } else {
            family_names::canonical_list(&proposal.trust_family)
                .map_err(|_| "invalid trusted family list".to_owned())?
        };
        next.notransit = proposal.notransit;
        next.max_transit_tunnels = proposal.max_transit_tunnels;
        next.trust_routers.clear();
        for text in &proposal.trust_routers {
            let mut bytes = [0u8; 32];
            let size = base64_decode(
                text.as_bytes(),
                &mut bytes,
                Limits {
                    input: 44,
                    output: 32,
                },
            )
            .map_err(|_| "invalid trusted router".to_owned())?;
            if size != 32 || bytes.iter().all(|byte| *byte == 0) {
                return Err("invalid trusted router".to_owned());
            }
            let hash = RouterHash::from_bytes(bytes);
            if next.trust_routers.contains(&hash) {
                return Err("duplicate trusted router".to_owned());
            }
            next.trust_routers.push(hash);
        }
        if next.trust_enabled && next.trust_routers.is_empty() && next.trust_family.is_empty() {
            return Err("trust requires at least one trusted router or family".to_owned());
        }
        if !(1..=8).contains(&proposal.exploratory_outbound_length)
            || !(1..=8).contains(&proposal.exploratory_inbound_length)
            || proposal.exploratory_outbound_quantity > 16
            || proposal.exploratory_inbound_quantity > 16
            || !(1..=7).contains(&proposal.httpproxy_inbound_length)
            || !(1..=7).contains(&proposal.httpproxy_outbound_length)
            || !(1..=16).contains(&proposal.httpproxy_inbound_quantity)
            || !(1..=16).contains(&proposal.httpproxy_outbound_quantity)
            || !matches!(proposal.httpproxy_profile, 1 | 2)
            || !(1..=512).contains(&proposal.httpproxy_max_window)
            || proposal.httpproxy_close_idle_ms > 86_400_000
            || !(1..=7).contains(&proposal.socksproxy_inbound_length)
            || !(1..=7).contains(&proposal.socksproxy_outbound_length)
            || !(1..=16).contains(&proposal.socksproxy_inbound_quantity)
            || !(1..=16).contains(&proposal.socksproxy_outbound_quantity)
            || !matches!(proposal.socksproxy_profile, 1 | 2)
            || !(1..=512).contains(&proposal.socksproxy_max_window)
            || proposal.socksproxy_close_idle_ms > 86_400_000
            || !(1..=7).contains(&proposal.shareddest_inbound_length)
            || !(1..=7).contains(&proposal.shareddest_outbound_length)
            || !(1..=16).contains(&proposal.shareddest_inbound_quantity)
            || !(1..=16).contains(&proposal.shareddest_outbound_quantity)
            || !matches!(proposal.shareddest_profile, 1 | 2)
            || (proposal.httpproxy_new_dest_on_resume && proposal.httpproxy_close_idle_ms == 0)
            || (proposal.socksproxy_new_dest_on_resume && proposal.socksproxy_close_idle_ms == 0)
        {
            return Err("invalid tunnel or client policy".to_owned());
        }
        next.outbound_length = proposal.exploratory_outbound_length;
        next.outbound_quantity = proposal.exploratory_outbound_quantity;
        next.inbound_length = proposal.exploratory_inbound_length;
        next.inbound_quantity = proposal.exploratory_inbound_quantity;
        next.httpproxy_destination.inbound.length = proposal.httpproxy_inbound_length;
        next.httpproxy_destination.outbound.length = proposal.httpproxy_outbound_length;
        next.httpproxy_destination.inbound.quantity = proposal.httpproxy_inbound_quantity;
        next.httpproxy_destination.outbound.quantity = proposal.httpproxy_outbound_quantity;
        next.httpproxy_destination.profile = proposal.httpproxy_profile;
        next.httpproxy_destination.max_window = proposal.httpproxy_max_window;
        next.httpproxy_close_idle_ms = proposal.httpproxy_close_idle_ms;
        next.httpproxy_new_dest_on_resume = proposal.httpproxy_new_dest_on_resume;
        next.socksproxy_destination.inbound.length = proposal.socksproxy_inbound_length;
        next.socksproxy_destination.outbound.length = proposal.socksproxy_outbound_length;
        next.socksproxy_destination.inbound.quantity = proposal.socksproxy_inbound_quantity;
        next.socksproxy_destination.outbound.quantity = proposal.socksproxy_outbound_quantity;
        next.socksproxy_destination.profile = proposal.socksproxy_profile;
        next.socksproxy_destination.max_window = proposal.socksproxy_max_window;
        next.socksproxy_close_idle_ms = proposal.socksproxy_close_idle_ms;
        next.socksproxy_new_dest_on_resume = proposal.socksproxy_new_dest_on_resume;
        next.shareddest_destination.inbound.length = proposal.shareddest_inbound_length;
        next.shareddest_destination.outbound.length = proposal.shareddest_outbound_length;
        next.shareddest_destination.inbound.quantity = proposal.shareddest_inbound_quantity;
        next.shareddest_destination.outbound.quantity = proposal.shareddest_outbound_quantity;
        next.shareddest_destination.profile = proposal.shareddest_profile;
        let httpproxy_address = proposal
            .httpproxy_address
            .parse::<std::net::IpAddr>()
            .map_err(|_| "invalid HTTP proxy address".to_owned())?;
        let socksproxy_address = proposal
            .socksproxy_address
            .parse::<std::net::IpAddr>()
            .map_err(|_| "invalid SOCKS proxy address".to_owned())?;
        let http_address = proposal
            .http_address
            .parse::<std::net::IpAddr>()
            .map_err(|_| "invalid web console address".to_owned())?;
        if proposal.http_user.is_empty()
            || proposal.http_user.len() > 128
            || proposal.http_user.chars().any(char::is_control)
        {
            return Err("invalid web console user".to_owned());
        }
        if proposal.http_hostname.is_empty()
            || proposal.http_hostname.len() > 253
            || proposal
                .http_hostname
                .bytes()
                .any(|byte| !byte.is_ascii_graphic() || byte == b'/' || byte == b'@')
        {
            return Err("invalid web console hostname".to_owned());
        }
        if proposal.http_webroot.is_empty()
            || proposal.http_webroot.len() > 128
            || !proposal.http_webroot.starts_with('/')
            || proposal
                .http_webroot
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ')
            || proposal.http_webroot.split('/').any(|part| part == "..")
        {
            return Err("invalid web console webroot".to_owned());
        }
        if !matches!(
            proposal.http_lang.as_str(),
            "english" | "german" | "spanish" | "french" | "italian" | "russian"
        ) {
            return Err("invalid web console language".to_owned());
        }
        if !matches!(proposal.http_theme.as_str(), "light" | "dark") {
            return Err("invalid web console theme".to_owned());
        }
        if !proposal.http_password.is_empty() {
            if proposal.http_password.len() > 256
                || proposal.http_password.chars().any(char::is_control)
            {
                return Err("invalid web console password".to_owned());
            }
            next.http_pass = proposal.http_password.clone();
        }
        if !proposal.i2pcontrol_password.is_empty() {
            if proposal.i2pcontrol_password.len() > 256
                || proposal.i2pcontrol_password.trim() != proposal.i2pcontrol_password
                || proposal.i2pcontrol_password.chars().any(char::is_control)
            {
                return Err("invalid I2pControl password".to_owned());
            }
            next.i2pcontrol_password = proposal.i2pcontrol_password.clone();
        }
        if proposal.http_auth && next.http_pass.is_empty() {
            return Err("HTTP console authentication requires configured password".to_owned());
        }
        next.httpproxy_enabled = proposal.httpproxy_enabled;
        next.httpproxy_address = httpproxy_address;
        next.httpproxy_port = proposal.httpproxy_port;
        next.socksproxy_enabled = proposal.socksproxy_enabled;
        next.socksproxy_address = socksproxy_address;
        next.socksproxy_port = proposal.socksproxy_port;
        next.http_enabled = proposal.http_enabled;
        next.http_address = http_address;
        next.http_port = proposal.http_port;
        next.http_auth = proposal.http_auth;
        next.http_user = proposal.http_user;
        next.http_strict_headers = proposal.http_strict_headers;
        next.http_hostname = proposal.http_hostname;
        next.http_webroot = proposal.http_webroot;
        next.http_lang = proposal.http_lang;
        next.http_show_total_tcsr = proposal.http_show_total_tcsr;
        next.http_theme = proposal.http_theme;
        let i2pcontrol_address = proposal
            .i2pcontrol_address
            .parse::<std::net::IpAddr>()
            .map_err(|_| "invalid I2pControl address".to_owned())?;
        if proposal.i2pcontrol_cert.is_empty()
            || proposal.i2pcontrol_cert.len() > 1024
            || proposal
                .i2pcontrol_cert
                .bytes()
                .any(|byte| byte.is_ascii_control())
        {
            return Err("invalid I2pControl certificate path".to_owned());
        }
        if proposal.i2pcontrol_key.is_empty()
            || proposal.i2pcontrol_key.len() > 1024
            || proposal
                .i2pcontrol_key
                .bytes()
                .any(|byte| byte.is_ascii_control())
        {
            return Err("invalid I2pControl key path".to_owned());
        }
        if !proposal.certs_dir.is_empty()
            && (proposal.certs_dir.len() > 1024
                || proposal
                    .certs_dir
                    .bytes()
                    .any(|byte| byte.is_ascii_control()))
        {
            return Err("invalid certs directory path".to_owned());
        }
        next.i2pcontrol_enabled = proposal.i2pcontrol_enabled;
        next.i2pcontrol_address = i2pcontrol_address;
        next.i2pcontrol_port = proposal.i2pcontrol_port;
        next.i2pcontrol_cert = std::path::PathBuf::from(proposal.i2pcontrol_cert);
        next.i2pcontrol_key = std::path::PathBuf::from(proposal.i2pcontrol_key);
        next.certs_dir =
            (!proposal.certs_dir.is_empty()).then(|| std::path::PathBuf::from(proposal.certs_dir));
        next.port = proposal.port;
        next.ipv4 = proposal.ipv4;
        next.ipv6 = proposal.ipv6;
        if !next.ipv4 && !next.ipv6 {
            return Err("at least one address family is required".to_owned());
        }
        if proposal.upnp_name.is_empty()
            || proposal.upnp_name.len() > 64
            || !proposal
                .upnp_name
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        {
            return Err("invalid UPnP name".to_owned());
        }
        next.nat = proposal.nat;
        next.upnp_enabled = proposal.upnp_enabled;
        next.upnp_name = proposal.upnp_name;
        match ghosts_i2p_core::config::parse_public_host(&proposal.host)
            .map_err(|_| "invalid host".to_owned())?
        {
            Some((host, port)) => {
                next.host = Some(host);
                next.host_port = port;
            }
            None => {
                next.host = None;
                next.host_port = None;
            }
        }
        next.ntcp2_enabled = proposal.ntcp2_enabled;
        next.ntcp2_published = proposal.ntcp2_published;
        next.ntcp2_port = proposal.ntcp2_port;
        next.ssu2_enabled = proposal.ssu2_enabled;
        next.ssu2_published = proposal.ssu2_published;
        next.ssu2_port = proposal.ssu2_port;
        next.addressbook_enabled = proposal.addressbook_enabled;
        next.sam_enabled = proposal.sam_enabled;
        next.sam_address = proposal
            .sam_address
            .parse::<std::net::IpAddr>()
            .map_err(|_| "invalid SAM address".to_owned())?;
        next.sam_port = proposal.sam_port;
        next.sam_udp_port = proposal.sam_udp_port;
        next.bob_enabled = proposal.bob_enabled;
        next.bob_address = proposal
            .bob_address
            .parse::<std::net::IpAddr>()
            .map_err(|_| "invalid BOB address".to_owned())?;
        next.bob_port = proposal.bob_port;
        next.i2cp_enabled = proposal.i2cp_enabled;
        next.i2cp_address = proposal
            .i2cp_address
            .parse::<std::net::IpAddr>()
            .map_err(|_| "invalid I2CP address".to_owned())?;
        next.i2cp_port = proposal.i2cp_port;
        Ok(next)
    }

    fn apply_tunnel_config_action(
        &mut self,
        action: TunnelConfigAction,
    ) -> Result<(TunnelConfigView, String), String> {
        let path = self
            .config
            .tun_conf
            .clone()
            .ok_or_else(|| "tunconf is not configured in main config".to_owned())?;
        let current = read_tunnel_config_text(&path)?;
        let parsed = parse_tunnels_config(&current, ParseLimits::default())
            .map_err(|_| "tunnel config is invalid".to_owned())?;
        let (candidate, message) = match action {
            TunnelConfigAction::Add(input) => {
                if parsed.tcp.iter().any(|section| section.name == input.name)
                    || parsed
                        .torrents
                        .iter()
                        .any(|section| section.name == input.name)
                {
                    return Err("tunnel section already exists".to_owned());
                }
                let block = format_tunnel_section(&input, None)?;
                let candidate = splice_tunnel_section(&current, &input.name, Some(&block), true)?;
                let message = format!("tunnel section {} added; restart required", input.name);
                (candidate, message)
            }
            TunnelConfigAction::Update(input) => {
                let existing = parsed
                    .tcp
                    .iter()
                    .find(|section| section.name == input.name)
                    .ok_or_else(|| "tunnel section not found".to_owned())?;
                let existing_kind = if existing.server { "server" } else { "client" };
                if input.kind != existing_kind {
                    return Err("cannot change tunnel section kind; remove and add".to_owned());
                }
                let block = format_tunnel_section(&input, Some(&existing.keys))?;
                let candidate = splice_tunnel_section(&current, &input.name, Some(&block), false)?;
                let message = format!("tunnel section {} updated; restart required", input.name);
                (candidate, message)
            }
            TunnelConfigAction::Remove { name } => {
                if !parsed.tcp.iter().any(|section| section.name == name) {
                    return Err("tunnel section not found".to_owned());
                }
                let candidate = splice_tunnel_section(&current, &name, None, false)?;
                let message = format!("tunnel section {name} removed; restart required");
                (candidate, message)
            }
        };
        let reparsed = parse_tunnels_config(&candidate, ParseLimits::default())
            .map_err(|_| "invalid tunnel section".to_owned())?;
        write_config_file(&path, &candidate)?;
        Ok((tunnel_config_view_from_parsed(&reparsed, true), message))
    }

    fn apply_geoip_action(&mut self, action: GeoIpAction) -> Result<(GeoIpView, String), String> {
        match action {
            GeoIpAction::Clear => {
                self.geoip = None;
                let view = GeoIpView {
                    configured: false,
                    loaded: false,
                    prefixes: 0,
                    countries: 0,
                    message: "Offline GeoIP not configured".to_owned(),
                };
                self.geoip_view = view.clone();
                Ok((view, "GeoIP dataset cleared".to_owned()))
            }
            GeoIpAction::Load { path } => {
                let database = crate::geoip::GeoIpDb::load(std::path::Path::new(&path))
                    .map_err(|_| "offline GeoIP dataset unavailable".to_owned())?;
                let view = GeoIpView {
                    configured: true,
                    loaded: true,
                    prefixes: database.prefix_count(),
                    countries: database.country_count(),
                    message: "Offline GeoIP dataset loaded".to_owned(),
                };
                self.geoip = Some(Arc::new(database));
                self.geoip_view = view.clone();
                Ok((view, "Offline GeoIP dataset loaded".to_owned()))
            }
        }
    }

    fn apply_config_proposal(&mut self, proposal: ConfigProposal) -> Result<String, String> {
        let next = self.config_proposal_to_config(proposal)?;
        if next.reload_requires_restart(&self.config) {
            let path = self.config_path.clone().ok_or_else(|| {
                "configuration change requires restart and no config file is configured".to_owned()
            })?;
            let text = format_config_file(&next)
                .ok_or_else(|| "configuration serialization failed".to_owned())?;
            write_config_file(&path, &text)?;
            return Ok("configuration saved; restart required".to_owned());
        }
        let saved = if let Some(path) = self.config_path.clone() {
            let text = format_config_file(&next)
                .ok_or_else(|| "configuration serialization failed".to_owned())?;
            let old = std::fs::read_to_string(&path).ok();
            write_config_file(&path, &text)?;
            Some((path, old))
        } else {
            None
        };
        match self.apply_next_config(next) {
            Ok(()) => Ok(if saved.is_some() {
                "configuration applied and saved".to_owned()
            } else {
                "configuration applied in memory (no config path)".to_owned()
            }),
            Err(error) => {
                if let Some((path, old)) = saved {
                    match old {
                        Some(old) => {
                            let _ = write_config_file(&path, &old);
                        }
                        None => {
                            let _ = std::fs::remove_file(path);
                        }
                    }
                }
                Err(error)
            }
        }
    }

    fn wall(&self) -> Result<Timestamp, LiveError> {
        let wall = self.clock.wall().map_err(|_| LiveError::Config)?;
        let adjusted = if self.ntp_offset_ms != 0 {
            wall.adjusted(self.ntp_offset_ms)
                .map_err(|_| LiveError::Config)?
        } else if let Some(adjuster) = &self.peer_time {
            let mono = self.clock.monotonic().map_err(|_| LiveError::Config)?;
            adjuster
                .adjusted(wall, mono)
                .map_err(|_| LiveError::Config)?
        } else {
            wall
        };
        let floor = self.wall_floor_ms.load(Ordering::Relaxed);
        if adjusted.millis() < floor {
            return Ok(Timestamp::from_millis(floor));
        }
        self.wall_floor_ms
            .store(adjusted.millis(), Ordering::Relaxed);
        Ok(adjusted)
    }

    fn record_peer_time(
        &mut self,
        peer: RouterHash,
        remote_seconds: Option<u32>,
        wall: Timestamp,
        mono: Monotonic,
    ) {
        let Some(remote_seconds) = remote_seconds else {
            return;
        };
        let Some(adjuster) = self.peer_time.as_mut() else {
            return;
        };
        let local_seconds = i64::try_from(wall.seconds()).unwrap_or(i64::MAX / 1000);
        let offset_seconds = i64::from(remote_seconds) - local_seconds;
        if offset_seconds.abs() <= 15 {
            return;
        }
        let offset_ms = offset_seconds.saturating_mul(1000);
        let source = u64::from_be_bytes(peer.as_bytes()[..8].try_into().expect("eight bytes"));
        if !matches!(
            adjuster.submit(source, offset_ms, Duration::from_millis(1), mono),
            Ok(true)
        ) {
            return;
        }
        if let Ok(adjusted) = adjuster.adjusted(wall, mono) {
            let applied = i64::try_from(adjusted.millis()).unwrap_or(i64::MAX)
                - i64::try_from(wall.millis()).unwrap_or(i64::MAX);
            self.note_log(
                "info",
                "time",
                format!("peer-derived clock consensus: offset {applied} ms"),
            );
        }
    }
    fn mono(&self) -> Result<Monotonic, LiveError> {
        self.clock.monotonic().map_err(|_| LiveError::Config)
    }
    fn time(&self) -> Result<Time, LiveError> {
        Ok(Time {
            wall: self.wall()?,
            mono: self.mono()?,
        })
    }

    fn queue_write(connection: &mut Connection, bytes: &[u8]) -> Result<(), LiveError> {
        if connection.write_buf.len() - connection.write_offset + bytes.len() > MAX_WRITE_BUFFER {
            return Err(LiveError::Oversized);
        }
        if connection.write_offset > 0 && connection.write_offset >= connection.write_buf.len() / 2
        {
            connection.write_buf.drain(..connection.write_offset);
            connection.write_offset = 0;
        }
        connection.write_buf.extend_from_slice(bytes);
        Ok(())
    }

    fn flush_connection(connection: &mut Connection) -> Result<bool, LiveError> {
        while connection.write_offset < connection.write_buf.len() {
            match connection
                .stream
                .write(&connection.write_buf[connection.write_offset..])
            {
                Ok(0) => return Ok(false),
                Ok(n) => connection.write_offset += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(true),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        connection.write_buf.clear();
        connection.write_offset = 0;
        Ok(true)
    }

    fn should_replace_connection(
        &self,
        peer: RouterHash,
        existing_id: usize,
        new_outbound: bool,
    ) -> bool {
        let Some(existing) = self.connections.get(&existing_id) else {
            return true;
        };
        should_replace_ntcp2_connection(self.identity(), peer, existing.outbound, new_outbound)
    }

    fn drop_superseded_connection(&mut self, id: usize) {
        if let Some(mut old) = self.connections.remove(&id) {
            let _ = self.poll.registry().deregister(&mut old.stream);
            old.state = State::Closed;
        }
    }

    fn close_connection(&mut self, mut connection: Connection) {
        let owns_peer = match connection.peer {
            Some(peer) => self.by_peer.get(&peer) == Some(&connection.id),
            None => true,
        };
        if owns_peer {
            if let Some(peer) = connection.peer {
                self.by_peer.remove(&peer);
            }
            if let Some(handle) = connection.handle
                && let Ok(mono) = self.mono()
            {
                let _ = self.engine.disconnect_session(handle, mono);
            }
        }
        connection.state = State::Closed;
    }

    pub fn connect(
        &mut self,
        remote_record: Vec<u8>,
        target: SocketAddr,
    ) -> Result<RouterHash, LiveError> {
        if !self.settings.ntcp_enabled || !self.online {
            return Err(LiveError::NotConfigured);
        }
        if self.connections.len() >= self.settings.max_connections {
            return Err(LiveError::Capacity);
        }
        let wall = self.wall()?;
        let info = RouterInfo::parse(&remote_record)?;
        info.verify_envelope(
            self.network(),
            wall,
            Duration::from_secs(27 * 3600),
            Duration::from_secs(120),
        )?;
        let remote_id = RouterHash::from_bytes(*info.identity().ident_hash().as_bytes());
        let family = self.family_certs.verify_router(&info)?;
        if !self.is_trusted_peer(&remote_id, family.as_deref()) {
            return Err(LiveError::Untrusted);
        }
        if self.by_peer.contains_key(&remote_id) {
            return Err(LiveError::Capacity);
        }
        let handle = self
            .engine
            .reserve_session(remote_id, Mode::Ntcp2, self.mono()?)?;
        let mut stream = if let Some(proxy) = self.config.ntcp2_proxy.as_deref() {
            let stream =
                crate::reseed_tls::open_proxy_tcp(proxy, &target.ip().to_string(), target.port())?;
            let _ = stream.set_read_timeout(None);
            let _ = stream.set_write_timeout(None);
            stream.set_nonblocking(true)?;
            TcpStream::from_std(stream)
        } else {
            TcpStream::connect(target)?
        };
        stream.set_nodelay(true)?;
        let id = self.next_connection_id;
        self.next_connection_id = self.next_connection_id.wrapping_add(1);
        let token = Token(TOKEN_NTCP_BASE + id);
        self.poll.registry().register(
            &mut stream,
            token,
            Interest::READABLE | Interest::WRITABLE,
        )?;
        let now = Instant::now();
        let connection = Connection {
            id,
            outbound: true,
            stream,
            state: State::Connecting {
                remote_record,
                remote_id,
                handle,
            },
            read_buf: Vec::new(),
            write_buf: Vec::new(),
            write_offset: 0,
            created: now,
            last_activity: now,
            peer: Some(remote_id),
            handle: Some(handle),
            padding: self.settings.padding,
        };
        self.connections.insert(id, connection);
        self.by_peer.insert(remote_id, id);
        self.remember_family_member(remote_id, family);
        Ok(remote_id)
    }

    fn accept_ntcp2(&mut self) -> Result<(), LiveError> {
        if !self.online {
            return Ok(());
        }
        let Some(listener) = self.listener.as_mut() else {
            return Ok(());
        };
        loop {
            match listener.accept() {
                Ok((mut stream, _address)) => {
                    if self.connections.len() >= self.settings.max_connections {
                        drop(stream);
                        continue;
                    }
                    stream.set_nodelay(true)?;
                    let id = self.next_connection_id;
                    self.next_connection_id = self.next_connection_id.wrapping_add(1);
                    let token = Token(TOKEN_NTCP_BASE + id);
                    self.poll.registry().register(
                        &mut stream,
                        token,
                        Interest::READABLE | Interest::WRITABLE,
                    )?;
                    let now = Instant::now();
                    self.connections.insert(
                        id,
                        Connection {
                            id,
                            outbound: false,
                            stream,
                            state: State::ResponderWaitRequest,
                            read_buf: Vec::new(),
                            write_buf: Vec::new(),
                            write_offset: 0,
                            created: now,
                            last_activity: now,
                            peer: None,
                            handle: None,
                            padding: self.settings.padding,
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

    fn accept_control(&mut self) -> Result<(), LiveError> {
        let Some(listener) = self.control_listener.as_mut() else {
            return Ok(());
        };
        loop {
            match listener.accept() {
                Ok((mut stream, _address)) => {
                    if self.control_conns.len() >= MAX_CONTROL_CONNECTIONS {
                        drop(stream);
                        continue;
                    }
                    let id = self.next_control_id;
                    self.next_control_id = self.next_control_id.wrapping_add(1);
                    let token = Token(TOKEN_CONTROL_BASE + id);
                    self.poll.registry().register(
                        &mut stream,
                        token,
                        Interest::READABLE | Interest::WRITABLE,
                    )?;
                    self.control_conns.insert(
                        id,
                        ControlConn {
                            stream,
                            read_buf: Vec::new(),
                            write_buf: Vec::new(),
                            write_offset: 0,
                            close_after_write: false,
                            created: Instant::now(),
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

    fn control_readable(&mut self, id: usize) -> Result<(), LiveError> {
        let mut eof = false;
        {
            let Some(connection) = self.control_conns.get_mut(&id) else {
                return Ok(());
            };
            let mut buffer = [0u8; 4096];
            loop {
                match connection.stream.read(&mut buffer) {
                    Ok(0) => {
                        eof = true;
                        break;
                    }
                    Ok(n) => {
                        if connection.read_buf.len() + n > MAX_REQUEST + 2 {
                            connection.close_after_write = true;
                            break;
                        }
                        connection.read_buf.extend_from_slice(&buffer[..n]);
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
        }
        let wall = self.wall()?;
        let Some(connection) = self.control_conns.get_mut(&id) else {
            return Ok(());
        };
        let complete = connection
            .read_buf
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map(|position| position + 1)
            .unwrap_or(0);
        let lines: Vec<Vec<u8>> = connection.read_buf[..complete]
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| line.to_vec())
            .collect();
        if complete > 0 {
            connection.read_buf.drain(..complete);
        }
        if eof {
            connection.close_after_write = true;
        }
        let mut shutdown = false;
        let mut restart = false;
        if let Some(control) = self.control.as_mut() {
            for line in lines {
                let response = control.handle_local(&line, wall.seconds());
                if connection.write_buf.len() - connection.write_offset + response.len() + 1
                    > MAX_WRITE_BUFFER
                {
                    return Err(LiveError::Oversized);
                }
                connection.write_buf.extend_from_slice(&response);
                connection.write_buf.push(b'\n');
            }
            shutdown = control.shutdown_requested();
            restart = control.restart_requested();
        }
        if shutdown {
            self.shutdown_requested = true;
        }
        if restart {
            self.restart_requested = true;
        }
        Ok(())
    }

    fn flush_control(&mut self, id: usize) -> Result<bool, LiveError> {
        let Some(connection) = self.control_conns.get_mut(&id) else {
            return Ok(false);
        };
        while connection.write_offset < connection.write_buf.len() {
            match connection
                .stream
                .write(&connection.write_buf[connection.write_offset..])
            {
                Ok(0) => return Ok(false),
                Ok(n) => connection.write_offset += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(true),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        if connection.close_after_write {
            return Ok(false);
        }
        connection.write_buf.clear();
        connection.write_offset = 0;
        Ok(true)
    }

    fn start_initiator(
        &mut self,
        connection: &mut Connection,
        remote_record: &[u8],
        remote_id: RouterHash,
        handle: Handle,
    ) -> Result<(), LiveError> {
        let time = self.time()?;
        let (initiator, request) = Initiator::start_with_reserved_policy_and_version(
            self.engine.encryption_key(),
            &self.local_record,
            remote_record,
            self.network(),
            time,
            connection.padding,
            self.config.ntcp2_version,
            self.config.reservedrange,
        )?;
        Self::queue_write(connection, &request)?;
        connection.state = State::InitiatorWaitCreated {
            initiator,
            handle,
            remote_id,
        };
        let _ = Self::flush_connection(connection)?;
        Ok(())
    }

    fn process_local_database_message(
        &mut self,
        message: &Message<'_>,
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        match message.kind() {
            Kind::DatabaseStore => {
                if let Payload::Store(store) = message.decode(wall)? {
                    let observed = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
                    self.handle_database_store(store, None, observed, wall)?;
                }
            }
            Kind::DatabaseSearchReply => {
                // Replies arriving through an inbound tunnel do not carry an
                // authenticated transport source; the request correlator must
                // not accept unauthenticated hints. Signed DatabaseStores are
                // validated above and still complete a lookup via the store.
            }
            _ => {}
        }
        Ok(())
    }

    fn deliver_tunnel_complete(
        &mut self,
        complete: Complete,
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        let message = complete.message();
        let kind = message.kind();
        let id = message.id();
        let expires = message.expires();
        let payload = message.payload().to_vec();
        match complete.delivery {
            Delivery::Router(router) => {
                if router == self.identity() {
                    let _ = message.decode(wall)?;
                    self.process_local_database_message(&message, wall)?;
                    if kind == Kind::DatabaseLookup
                        && let Payload::Lookup(lookup) = message.decode(wall)?
                    {
                        self.handle_lookup_request(&lookup, wall)?;
                    }
                    if kind == Kind::Garlic {
                        self.process_build_reply_garlic(&message, wall)?;
                        self.process_router_garlic(&message, wall)?;
                        self.process_encrypted_lookup_reply(&message, wall)?;
                    }
                    self.received.push(ReceivedMessage {
                        peer: self.identity(),
                        kind,
                        id,
                        expires,
                        payload,
                    });
                } else {
                    self.pending_outbound.push(PendingOutbound {
                        peer: router,
                        kind,
                        id,
                        expires,
                        payload,
                    });
                }
            }
            Delivery::Local => {
                if kind == Kind::ShortTunnelBuildReply {
                    let mono = self.mono()?;
                    let _ = self.finish_outbound_tunnel(&message, wall, mono);
                } else {
                    let _ = message.decode(wall)?;
                    self.process_local_destination_message(&message, wall)?;
                    self.process_local_database_message(&message, wall)?;
                    if message.kind() == Kind::Garlic {
                        self.process_build_reply_garlic(&message, wall)?;
                        self.process_router_garlic(&message, wall)?;
                        self.process_encrypted_lookup_reply(&message, wall)?;
                    }
                }
                self.received.push(ReceivedMessage {
                    peer: self.identity(),
                    kind,
                    id,
                    expires,
                    payload,
                });
            }
            Delivery::Tunnel(target) => {
                let mono = self.mono()?;
                if target.router == self.identity() {
                    if let Some(registry) = self.transit.as_mut()
                        && let Ok(frames) =
                            registry.gateway_message(target.tunnel, &message, wall, mono)
                    {
                        for (router, frame) in frames {
                            let forwarded = Message::parse(Format::Full, &frame)?;
                            self.pending_outbound.push(PendingOutbound {
                                peer: router,
                                kind: forwarded.kind(),
                                id: forwarded.id(),
                                expires: forwarded.expires(),
                                payload: forwarded.payload().to_vec(),
                            });
                        }
                    }
                } else {
                    let payload = tunnel_gateway(target.tunnel, &message)?;
                    let wrapper = Message::new(
                        Kind::TunnelGateway,
                        Self::random_message_id()?,
                        message.expires(),
                        &payload,
                    )?;
                    self.pending_outbound.push(PendingOutbound {
                        peer: target.router,
                        kind: wrapper.kind(),
                        id: wrapper.id(),
                        expires: wrapper.expires(),
                        payload: wrapper.payload().to_vec(),
                    });
                }
            }
        }
        Ok(())
    }

    fn process_plaintext(
        &mut self,
        connection: &mut Connection,
        plaintext: &[u8],
        wall: Timestamp,
    ) -> Result<bool, LiveError> {
        let mut cursor = ByteCursor::new(plaintext);
        let mut termination = false;
        let peer = connection.peer.ok_or(LiveError::NotConnected)?;
        while !cursor.is_empty() {
            let kind = cursor
                .read_u8()
                .map_err(|_| LiveError::Protocol(I2npError::Truncated))?;
            let len = cursor
                .read_u16_be()
                .map_err(|_| LiveError::Protocol(I2npError::Truncated))?;
            let body = cursor
                .read_bytes(len.into())
                .map_err(|_| LiveError::Protocol(I2npError::Truncated))?;
            match kind {
                2 => {
                    let (&_flags, record) = body
                        .split_first()
                        .ok_or(LiveError::Protocol(I2npError::Truncated))?;
                    if let Err(error) = self.admit_peer_record(connection, record, wall) {
                        match error {
                            LiveError::Engine(EngineError::Store(
                                ghosts_i2p_netdb::store::Error::Capacity
                                | ghosts_i2p_netdb::store::Error::Budget,
                            )) => {
                                self.note_log(
                                    "debug",
                                    "netdb",
                                    "peer RouterInfo not stored (NetDb capacity/budget full)",
                                );
                            }
                            error => return Err(error),
                        }
                    }
                }
                3 => {
                    let observed_ip = Self::observed_ip(connection);
                    self.process_transport_message(peer, observed_ip, body, wall)?;
                }
                4 => {
                    termination = true;
                }
                _ => {}
            }
        }
        Ok(termination)
    }

    fn connection_readable(&mut self, connection: &mut Connection) -> Result<(), LiveError> {
        let mut buffer = [0u8; 8192];
        let mut eof = false;
        loop {
            match connection.stream.read(&mut buffer) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    if connection.read_buf.len() + n > MAX_READ_BUFFER {
                        return Err(LiveError::Oversized);
                    }
                    connection.read_buf.extend_from_slice(&buffer[..n]);
                    connection.last_activity = Instant::now();
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            }
        }
        if eof {
            return Err(LiveError::Io(io::ErrorKind::UnexpectedEof));
        }
        loop {
            let time = self.time()?;
            match &mut connection.state {
                State::ResponderWaitRequest => {
                    let needed = responder_request_len_with_reserved_policy_and_version(
                        self.engine.encryption_key(),
                        &self.local_record,
                        &connection.read_buf,
                        self.network(),
                        time,
                        self.config.ntcp2_version,
                        self.config.reservedrange,
                    )?;
                    let Some(needed) = needed else {
                        break;
                    };
                    if connection.read_buf.len() < needed {
                        break;
                    }
                    let request = connection.read_buf[..needed].to_vec();
                    let (responder, created) = Responder::accept_with_reserved_policy_and_version(
                        self.engine.encryption_key(),
                        &self.local_record,
                        &request,
                        self.network(),
                        time,
                        connection.padding,
                        &mut self.replay,
                        self.config.ntcp2_version,
                        self.config.reservedrange,
                    )?;
                    connection.read_buf.drain(..needed);
                    Self::queue_write(connection, &created)?;
                    connection.state = State::ResponderWaitConfirmation { responder };
                    let _ = Self::flush_connection(connection)?;
                }
                State::ResponderWaitConfirmation { .. } => {
                    let needed = match &connection.state {
                        State::ResponderWaitConfirmation { responder } => {
                            responder.confirmation_len()
                        }
                        _ => unreachable!(),
                    };
                    if connection.read_buf.len() < needed {
                        break;
                    }
                    let confirmation = connection.read_buf[..needed].to_vec();
                    let state = std::mem::replace(&mut connection.state, State::Closed);
                    let State::ResponderWaitConfirmation { responder } = state else {
                        unreachable!()
                    };
                    let session = responder.finish(&confirmation, time)?;
                    let peer = session.peer();
                    let peer_record = session.peer_record().to_vec();
                    let peer_info = RouterInfo::parse(&peer_record)?;
                    let peer_family = self.family_certs.verify_router(&peer_info)?;
                    if !self.is_trusted_peer(&peer, peer_family.as_deref()) {
                        return Err(LiveError::Untrusted);
                    }
                    let existing = self
                        .by_peer
                        .get(&peer)
                        .copied()
                        .filter(|id| *id != connection.id);
                    if let Some(old_id) = existing
                        && !self.should_replace_connection(peer, old_id, false)
                    {
                        return Err(LiveError::NotConnected);
                    }
                    let handle = self.engine.reserve_session(peer, Mode::Ntcp2, time.mono)?;
                    self.engine.establish_session(handle, peer, time.mono)?;
                    if let Some(old_id) = existing {
                        self.drop_superseded_connection(old_id);
                    }
                    connection.read_buf.drain(..needed);
                    connection.peer = Some(peer);
                    connection.handle = Some(handle);
                    self.by_peer.insert(peer, connection.id);
                    self.remember_family_member(peer, peer_family);
                    let _ = self.admit_peer_record(connection, &peer_record, time.wall);
                    connection.state = State::Data { session };
                    self.note_log(
                        "info",
                        "ntcp2",
                        format!("session established with {}", hex_bytes(peer.as_bytes())),
                    );
                }
                State::InitiatorWaitCreated { .. } => {
                    let needed = match &connection.state {
                        State::InitiatorWaitCreated { initiator, .. } => {
                            initiator.expected_created_len(&connection.read_buf, time)?
                        }
                        _ => unreachable!(),
                    };
                    let Some(needed) = needed else {
                        break;
                    };
                    if connection.read_buf.len() < needed {
                        break;
                    }
                    let created = connection.read_buf[..needed].to_vec();
                    let state = std::mem::replace(&mut connection.state, State::Closed);
                    let State::InitiatorWaitCreated {
                        initiator,
                        handle,
                        remote_id,
                    } = state
                    else {
                        unreachable!()
                    };
                    let existing = self
                        .by_peer
                        .get(&remote_id)
                        .copied()
                        .filter(|id| *id != connection.id);
                    if let Some(old_id) = existing
                        && !self.should_replace_connection(remote_id, old_id, true)
                    {
                        return Err(LiveError::NotConnected);
                    }
                    let (confirmation, session) = initiator.confirm(&created, time)?;
                    let peer_record = session.peer_record().to_vec();
                    connection.read_buf.drain(..needed);
                    Self::queue_write(connection, &confirmation)?;
                    self.engine
                        .establish_session(handle, remote_id, time.mono)?;
                    if let Some(old_id) = existing {
                        self.drop_superseded_connection(old_id);
                    }
                    self.by_peer.insert(remote_id, connection.id);
                    let _ = self.admit_peer_record(connection, &peer_record, time.wall);
                    connection.state = State::Data { session };
                    self.note_log(
                        "info",
                        "ntcp2",
                        format!(
                            "session established with {}",
                            hex_bytes(remote_id.as_bytes())
                        ),
                    );
                    let _ = Self::flush_connection(connection)?;
                }
                State::Data { .. } => {
                    if connection.read_buf.is_empty() {
                        break;
                    }
                    let (used, plaintext, closed) = match &mut connection.state {
                        State::Data { session } => {
                            let Received { used, plaintext } =
                                session.receive(&connection.read_buf, time.wall)?;
                            let closed = session.is_closed();
                            (used, plaintext, closed)
                        }
                        _ => unreachable!(),
                    };
                    if used == 0 {
                        break;
                    }
                    connection.read_buf.drain(..used);
                    let mut terminate = false;
                    if let Some(plaintext) = plaintext {
                        terminate = self.process_plaintext(connection, &plaintext, time.wall)?;
                    }
                    if terminate || closed {
                        return Err(LiveError::Ntcp2(Ntcp2Error::Closed));
                    }
                }
                State::Connecting { .. } | State::Closed => break,
            }
        }
        Ok(())
    }

    fn connection_writable(&mut self, connection: &mut Connection) -> Result<(), LiveError> {
        if matches!(connection.state, State::Connecting { .. }) {
            if let Some(error) = connection.stream.take_error()? {
                return Err(error.into());
            }
            let state = std::mem::replace(&mut connection.state, State::Closed);
            let State::Connecting {
                remote_record,
                remote_id,
                handle,
            } = state
            else {
                unreachable!()
            };
            self.start_initiator(connection, &remote_record, remote_id, handle)?;
            return Ok(());
        }
        let _ = Self::flush_connection(connection)?;
        Ok(())
    }

    fn flush_pending_outbound(&mut self) -> Result<(), LiveError> {
        if !self.online {
            return Ok(());
        }
        let now = Instant::now();
        let mut pending: Vec<PendingOutbound> = self
            .deferred_outbound
            .drain(..)
            .filter(|(queued, _)| now.duration_since(*queued) < Duration::from_secs(10))
            .map(|(_, item)| item)
            .collect();
        pending.append(&mut self.pending_outbound);
        let wall = self.wall()?;
        pending.retain(|item| item.expires > wall);
        for item in pending {
            let result = {
                let message = Message::new(item.kind, item.id, item.expires, &item.payload)?;
                self.send_i2np(item.peer, &message)
            };
            match result {
                Ok(()) => {}
                Err(LiveError::NotConnected) => {
                    if self.deferred_outbound.len() < 64 {
                        self.deferred_outbound.push((now, item));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn pump_outbound(&mut self) -> Result<(), LiveError> {
        if !self.online {
            return Ok(());
        }
        loop {
            let time = self.time()?;
            let next = self.engine.next_frame(time.mono, time.wall)?;
            let Some((handle, frame)) = next else {
                break;
            };
            let peer = handle.peer();
            if frame.mode() == Mode::Ssu2 {
                let expires = frame.expires();
                let bytes = frame.bytes().to_vec();
                self.ssu2_send_transport(peer, &bytes, expires)?;
                continue;
            }
            let Some(&conn_id) = self.by_peer.get(&peer) else {
                let _ = self.engine.disconnect_session(handle, time.mono);
                continue;
            };
            let Some(mut connection) = self.connections.remove(&conn_id) else {
                let _ = self.engine.disconnect_session(handle, time.mono);
                continue;
            };
            let result = match &mut connection.state {
                State::Data { session } => match session.seal_queued(frame, time.wall) {
                    Ok(bytes) => Self::queue_write(&mut connection, &bytes).and_then(|_| {
                        if Self::flush_connection(&mut connection)? {
                            Ok(())
                        } else {
                            Err(LiveError::Io(io::ErrorKind::WriteZero))
                        }
                    }),
                    Err(error) => Err(error.into()),
                },
                _ => Err(LiveError::NotConnected),
            };
            if result.is_ok() {
                connection.last_activity = Instant::now();
                self.connections.insert(conn_id, connection);
            } else {
                self.close_connection(connection);
                result?;
            }
        }
        Ok(())
    }

    fn ntp_readable(&mut self) {
        let Some(mut runtime) = self.ntp.take() else {
            return;
        };
        let mut processed = 0usize;
        while processed < 16 {
            let progress = {
                let mut io = NtpSocket(&mut runtime.socket);
                runtime.supervisor.receive(&self.clock, &mut io)
            };
            match progress {
                Ok(NtpProgress::Idle) | Ok(NtpProgress::Stopped) => break,
                Ok(NtpProgress::Ignored) => processed += 1,
                Ok(_) => {
                    processed += 1;
                    self.update_ntp_offset(&mut runtime);
                }
                Err(_) => break,
            }
        }
        self.ntp = Some(runtime);
    }

    fn ntp_tick(&mut self) {
        let Some(mut runtime) = self.ntp.take() else {
            return;
        };
        let now = Instant::now();
        if now.duration_since(runtime.last_tick) >= Duration::from_millis(100) {
            runtime.last_tick = now;
            let progress = {
                let mut io = NtpSocket(&mut runtime.socket);
                runtime.supervisor.tick(&self.clock, &mut io)
            };
            if progress.is_ok() {
                self.update_ntp_offset(&mut runtime);
            }
        }
        self.ntp = Some(runtime);
    }

    fn expire_connections(&mut self) {
        let now = Instant::now();
        let expired: Vec<usize> = self
            .connections
            .iter()
            .filter_map(|(&id, connection)| {
                let timed_out = match connection.state {
                    State::Data { .. } => {
                        now.duration_since(connection.last_activity) > self.settings.idle_timeout
                    }
                    _ => now.duration_since(connection.created) > self.settings.handshake_timeout,
                };
                timed_out.then_some(id)
            })
            .collect();
        for id in expired {
            if let Some(connection) = self.connections.remove(&id) {
                self.close_connection(connection);
            }
        }
        let control_expired: Vec<usize> = self
            .control_conns
            .iter()
            .filter_map(|(&id, connection)| {
                (now.duration_since(connection.created) > Duration::from_secs(5)).then_some(id)
            })
            .collect();
        for id in control_expired {
            self.control_conns.remove(&id);
        }
    }

    /// Poll the OS selector once, process descriptors and flush queued frames.
    pub fn poll_once(&mut self, timeout: Duration) -> Result<usize, LiveError> {
        self.signal_tick();
        self.events.clear();
        self.poll.poll(&mut self.events, Some(timeout))?;
        let tokens: Vec<(Token, bool, bool)> = self
            .events
            .iter()
            .map(|event| (event.token(), event.is_readable(), event.is_writable()))
            .collect();
        for (token, readable, writable) in tokens {
            let token_index = token.0;
            if token == TOKEN_NTCP_LISTENER && readable {
                self.accept_ntcp2()?;
            } else if token == TOKEN_CONTROL_LISTENER && readable {
                self.accept_control()?;
            } else if token == TOKEN_CONTROL_TLS_LISTENER && readable {
                self.accept_control_tls()?;
            } else if token == TOKEN_WEB_LISTENER && readable {
                self.accept_web_console()?;
            } else if token == TOKEN_SOCKS_LISTENER && readable {
                self.accept_service_client(client::ServiceKind::Socks)?;
            } else if token == TOKEN_HTTP_LISTENER && readable {
                self.accept_service_client(client::ServiceKind::Http)?;
            } else if token == TOKEN_SAM_LISTENER && readable {
                self.accept_service_client(client::ServiceKind::Sam)?;
            } else if token == TOKEN_I2CP_LISTENER && readable {
                self.accept_service_client(client::ServiceKind::I2cp)?;
            } else if token == TOKEN_BOB_LISTENER && readable {
                self.accept_bob()?;
            } else if (TOKEN_BOB_PROXY_BASE..TOKEN_BOB_PROXY_BASE + MAX_BOB_PROXY)
                .contains(&token_index)
            {
                let id = (token_index - TOKEN_BOB_PROXY_BASE) as u16;
                if readable {
                    self.accept_bob_proxy(id)?;
                }
            } else if token == TOKEN_SSU2_UDP && readable {
                self.ssu2_readable()?;
            } else if token == TOKEN_SSU2_PROXY_TCP {
                self.ssu2_proxy_event(readable, writable)?;
            } else if token == TOKEN_NTP_UDP && readable {
                self.ntp_readable();
            } else if token == TOKEN_SAM_UDP && readable {
                self.sam_udp_readable()?;
            } else if (TOKEN_FORWARD_BASE..TOKEN_UDP_BASE).contains(&token_index) {
                let forward_id = (token_index - TOKEN_FORWARD_BASE) as u16;
                if readable {
                    self.accept_tcp_forward(forward_id)?;
                }
            } else if (TOKEN_UDP_BASE..TOKEN_CLIENT_BASE).contains(&token_index) {
                let listener_id = (token_index - TOKEN_UDP_BASE) as u16;
                if readable {
                    self.udp_readable(listener_id)?;
                }
            } else if (TOKEN_NTCP_BASE..TOKEN_CLIENT_BASE).contains(&token_index) {
                let id = token_index - TOKEN_NTCP_BASE;
                // Reconstruct a minimal event-like check via booleans.
                let Some(mut connection) = self.connections.remove(&id) else {
                    continue;
                };
                let mut result = Ok(());
                if writable {
                    result = self.connection_writable(&mut connection);
                }
                if result.is_ok() && readable {
                    if let Err(error) = self.connection_readable(&mut connection) {
                        result = Err(error);
                    } else {
                        result = self.connection_writable(&mut connection);
                    }
                }
                if result.is_ok() {
                    match Self::flush_connection(&mut connection) {
                        Ok(true) => {}
                        Ok(false) => result = Err(LiveError::Io(io::ErrorKind::WriteZero)),
                        Err(error) => result = Err(error),
                    }
                }
                if result.is_ok() {
                    connection.last_activity = Instant::now();
                    self.connections.insert(id, connection);
                } else {
                    let detail = result
                        .as_ref()
                        .err()
                        .map(|error| format!("{error:?}"))
                        .unwrap_or_default();
                    let peer = connection
                        .peer
                        .map(|peer| hex_bytes(peer.as_bytes()))
                        .unwrap_or_default();
                    self.close_connection(connection);
                    self.note_log(
                        "debug",
                        "ntcp2",
                        format!("connection {peer} closed: {detail}"),
                    );
                }
            } else if (TOKEN_CLIENT_BASE..TOKEN_CONTROL_BASE).contains(&token_index) {
                let id = token_index - TOKEN_CLIENT_BASE;
                if readable {
                    let _ = self.client_readable(id);
                }
            } else if (TOKEN_TLS_CONTROL_BASE..TOKEN_TLS_CONTROL_BASE + 300_000)
                .contains(&token_index)
            {
                let id = token_index - TOKEN_TLS_CONTROL_BASE;
                self.tls_control_event(id, readable, writable)?;
            } else if (TOKEN_WEB_BASE..TOKEN_WEB_BASE + 300_000).contains(&token_index) {
                let id = token_index - TOKEN_WEB_BASE;
                self.web_event(id, readable, writable)?;
            } else if (TOKEN_PROXY_BASE..TOKEN_PROXY_BASE + 300_000).contains(&token_index) {
                let id = token_index - TOKEN_PROXY_BASE;
                if readable || writable {
                    let _ = self.client_outproxy_event(id, readable, writable);
                }
            } else if (TOKEN_TORRENT_LISTENER_BASE
                ..TOKEN_TORRENT_LISTENER_BASE + torrent::MAX_TORRENT_SERVERS)
                .contains(&token_index)
            {
                let server_index = token_index - TOKEN_TORRENT_LISTENER_BASE;
                if readable {
                    self.accept_torrent_rpc(server_index)?;
                }
            } else if (TOKEN_TORRENT_CONN_BASE..TOKEN_TORRENT_CONN_BASE + 300_000)
                .contains(&token_index)
            {
                let id = token_index - TOKEN_TORRENT_CONN_BASE;
                if readable || writable {
                    self.torrent_event(id, readable, writable)?;
                }
            } else if token_index >= TOKEN_CONTROL_BASE {
                let id = token_index - TOKEN_CONTROL_BASE;
                if readable {
                    let _ = self.control_readable(id);
                }
                if writable || readable {
                    match self.flush_control(id) {
                        Ok(true) => {}
                        Ok(false) | Err(_) => {
                            self.control_conns.remove(&id);
                        }
                    }
                }
            }
        }
        self.drive_lookups()?;
        self.destination_idle_tick();
        self.destination_session_tick()?;
        if let Ok(wall) = self.wall() {
            self.floodfill.maintenance(Instant::now(), wall);
        }
        self.tunnel_tick()?;
        self.stream_tick()?;
        self.client_tick()?;
        self.addressbook_subscription_tick();
        self.tls_control_tick();
        self.web_tick();
        self.torrent_tick();
        self.torrent_network_tick();
        self.ssu2_tick()?;
        self.ntp_tick();
        self.flush_pending_outbound()?;
        self.pump_outbound()?;
        self.poll_publication();
        self.auto_dial_tick();
        self.netdb_discovery_tick()?;
        self.netdb_status_tick()?;
        self.nat_tick()?;
        self.expire_connections();
        if !self.settings.refresh_interval.is_zero()
            && self.last_refresh.elapsed() >= self.settings.refresh_interval
        {
            let _ = self.refresh_local_info();
            self.last_refresh = Instant::now();
        }
        if self.last_router_info_publish.elapsed() >= Duration::from_secs(60) {
            self.last_router_info_publish = Instant::now();
            let peers = self.established_peers();
            if !peers.is_empty()
                && let Ok(sent) = self.publish_router_info_to_floodfills(&peers)
                && sent > 0
            {
                self.note_log(
                    "debug",
                    "netdb",
                    format!("published local RouterInfo to {sent} floodfill(s)"),
                );
            }
        }
        self.publish_local_leasesets_tick();
        if self.last_summary_log.elapsed() >= Duration::from_secs(60) {
            self.last_summary_log = Instant::now();
            let outbound = self.outbound_pool.as_ref().map_or(0, |pool| pool.active());
            let summary = format!(
                "uptime={}s peers={} outbound_tunnels={} inbound_tunnels={} transit_tunnels={} routers={} leasesets={} streams={} clients={}",
                self.started.elapsed().as_secs(),
                self.established_peers().len(),
                outbound,
                self.inbound_ready.len(),
                self.transit_tunnel_count(),
                self.router_count(),
                self.remote_destinations.len(),
                self.streams.len(),
                self.client_conns.len(),
            );
            self.note_log("info", "stats", summary);
        }
        if !self.settings.cache_save_interval.is_zero()
            && self.last_cache_save.elapsed() >= self.settings.cache_save_interval
        {
            let allowed = zombie_cleanup_allowed(
                self.config.limits_zombies_micros,
                self.outbound_pool
                    .as_ref()
                    .and_then(|pool| pool.creation_success_rate_micros()),
            );
            if allowed && let Ok(wall) = self.wall() {
                let _ = self.engine.clean_store(wall);
            }
            let _ = self.save_cache();
            if self.config.persist_profiles {
                let _ = self.engine.save_profiles();
            }
            if self.config.persist_addressbook {
                let _ = self.save_address_book();
            }
            self.last_cache_save = Instant::now();
        }
        let bandwidth_update = self
            .control
            .as_mut()
            .and_then(|c| c.take_bandwidth_update());
        if let Some(kbps) = bandwidth_update
            && let Ok(mono) = self.mono()
            && self.engine.set_bandwidth_limit(kbps, mono).is_ok()
        {
            self.config.bandwidth =
                ghosts_i2p_core::config::Bandwidth::Limited(kbps.min(u64::from(u32::MAX)) as u32);
            let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
            if let Some(control) = self.control.as_mut() {
                control.push_log(
                    now,
                    "info",
                    "network",
                    format!("bandwidth limit applied: {kbps} KiB/s"),
                );
            }
        }
        let reload_requested = self
            .control
            .as_mut()
            .is_some_and(|c| c.take_reload_request());
        if reload_requested {
            let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
            let result = self.reload_config_from_file();
            if let Some(control) = self.control.as_mut() {
                control.set_reload_result_at(result, now);
            }
        }
        let config_proposal = self
            .control
            .as_mut()
            .and_then(|control| control.take_config_proposal());
        if let Some(proposal) = config_proposal {
            let result = self.apply_config_proposal(proposal);
            let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
            if let Some(control) = self.control.as_mut() {
                control.set_apply_result_at(result, now);
            }
        }
        let tunnel_config_actions = self
            .control
            .as_mut()
            .map(|control| control.take_tunnel_config_actions())
            .unwrap_or_default();
        for action in tunnel_config_actions {
            let result = self.apply_tunnel_config_action(action);
            let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
            if let Some(control) = self.control.as_mut() {
                control.set_tunnel_config_result_at(result, now);
            }
        }
        let geoip_actions = self
            .control
            .as_mut()
            .map(|control| control.take_geoip_actions())
            .unwrap_or_default();
        for action in geoip_actions {
            let result = self.apply_geoip_action(action);
            let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
            if let Some(control) = self.control.as_mut() {
                match result {
                    Ok((view, message)) => {
                        control.set_geoip_status(view);
                        control.push_log(now, "info", "geoip", message);
                    }
                    Err(message) => control.push_log(now, "warn", "geoip", message),
                }
            }
        }
        let service_actions = self
            .control
            .as_mut()
            .map(|control| control.take_service_actions())
            .unwrap_or_default();
        for action in service_actions {
            let result = self.apply_service_action(action);
            let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
            if let Some(control) = self.control.as_mut() {
                match result {
                    Ok(message) => control.push_log(now, "info", "services", message),
                    Err(message) => control.push_log(now, "warn", "services", message),
                }
            }
        }
        let destination_actions = self
            .control
            .as_mut()
            .map(|control| control.take_destination_actions())
            .unwrap_or_default();
        for action in destination_actions {
            let result = self.apply_destination_action(action);
            let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
            if let Some(control) = self.control.as_mut() {
                match result {
                    Ok(message) => control.push_log(now, "info", "destinations", message),
                    Err(message) => control.push_log(now, "warn", "destinations", message),
                }
            }
        }
        let tunnel_actions = self
            .control
            .as_mut()
            .map(|control| control.take_tunnel_actions())
            .unwrap_or_default();
        for action in tunnel_actions {
            let result = self.apply_tunnel_action(action);
            let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
            if let Some(control) = self.control.as_mut() {
                match result {
                    Ok(message) => control.push_log(now, "info", "tunnels", message),
                    Err(message) => control.push_log(now, "warn", "tunnels", message),
                }
            }
        }
        let torrent_actions = self
            .control
            .as_mut()
            .map(|control| control.take_torrent_actions())
            .unwrap_or_default();
        for action in torrent_actions {
            let result = self.apply_torrent_action(action);
            let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
            if let Some(control) = self.control.as_mut() {
                match result {
                    Ok(message) => control.push_log(now, "info", "torrents", message),
                    Err(message) => control.push_log(now, "warn", "torrents", message),
                }
            }
        }
        let peer_actions = self
            .control
            .as_mut()
            .map(|control| control.take_peer_actions())
            .unwrap_or_default();
        for action in peer_actions {
            let result = self.apply_peer_action(action);
            let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
            if let Some(control) = self.control.as_mut() {
                match result {
                    Ok(message) => control.push_log(now, "info", "peers", message),
                    Err(message) => control.push_log(now, "warn", "peers", message),
                }
            }
        }
        let lookup_actions = self
            .control
            .as_mut()
            .map(|control| control.take_lookup_actions())
            .unwrap_or_default();
        for action in lookup_actions {
            let result = self.apply_lookup_action(action);
            let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
            if let Some(control) = self.control.as_mut() {
                match result {
                    Ok(message) => control.push_log(now, "info", "lookup", message),
                    Err(message) => control.push_log(now, "warn", "lookup", message),
                }
            }
        }
        let reseed_actions = self
            .control
            .as_mut()
            .map(|control| control.take_reseed_actions())
            .unwrap_or_default();
        for action in reseed_actions {
            let result = self.apply_reseed_action(action);
            let now = self.wall().map(|wall| wall.seconds()).unwrap_or(0);
            if let Some(control) = self.control.as_mut() {
                match result {
                    Ok(message) => control.push_log(now, "info", "reseed", message),
                    Err(message) => control.push_log(now, "warn", "reseed", message),
                }
            }
        }
        let network = self.network();
        let destinations = self.collect_local_destination_statuses();
        let current_config = config_view(&self.config, self.config_path.is_some())?;
        let peers = self.collect_peer_statuses();
        let services = self.collect_service_statuses();
        let torrents = self.collect_torrent_statuses();
        let tunnel_details = self.collect_tunnel_details();
        let tunnels = TunnelStatus {
            outbound: self.tunnel_active(),
            outbound_pending: self.tunnel_pending(),
            inbound: self.inbound_tunnel_count(),
            inbound_pending: self.inbound_pending_count(),
        };
        let wall = self.wall()?;
        let floodfill_metrics = self.floodfill.metrics();
        let netdb_floodfills = if let Some((at, count)) = self.floodfill_count_cache
            && at.elapsed() < Duration::from_secs(5)
        {
            count
        } else {
            let count = self.stored_floodfill_count(wall)?;
            self.floodfill_count_cache = Some((Instant::now(), count));
            count
        };
        let netdb_leasesets = self
            .engine
            .lease_set_count(wall)?
            .saturating_add(floodfill_metrics.stored_leases);
        let floodfill_lookups = floodfill_metrics
            .lookups_served
            .saturating_add(floodfill_metrics.lookup_hints);
        if let Some(control) = self.control.as_mut() {
            control.set_local_destinations(destinations);
            control.set_peer_statuses(peers);
            control.set_service_statuses(services);
            control.set_torrent_statuses(torrents);
            control.set_tunnel_details(tunnel_details);
            control.set_tunnel_status(tunnels);
            control.set_config_snapshot(current_config);
            let tcp_client_forwards = self
                .tcp_forwards
                .values()
                .filter(|forward| matches!(forward.target, TcpForwardTarget::Destination { .. }))
                .count();
            let tcp_server_forwards = self
                .tcp_forwards
                .values()
                .filter(|forward| forward.listener.is_some())
                .count();
            let listeners = [
                self.socks_listener.is_some(),
                self.http_listener.is_some(),
                self.sam_listener.is_some(),
                self.i2cp_listener.is_some(),
            ]
            .into_iter()
            .filter(|enabled| *enabled)
            .count()
                + tcp_server_forwards
                + self.udp_listeners.len();
            control.set_router_info(
                env!("CARGO_PKG_VERSION"),
                "live",
                self.started.elapsed().as_secs(),
            );
            let transit_tunnels = self.transit.as_ref().map_or(0, Registry::active_count);
            control.set_runtime_stats(RuntimeStats {
                peers: self.by_peer.len(),
                ntcp_connections: self.connections.len(),
                outbound_tunnels: tunnels.outbound,
                outbound_tunnel_pending: tunnels.outbound_pending,
                inbound_tunnels: tunnels.inbound,
                inbound_tunnel_pending: tunnels.inbound_pending,
                transit_tunnels,
                netdb_routers: self.engine.router_count(),
                streams: self.streams.len(),
                client_connections: self.client_conns.len(),
                client_listeners: listeners,
                descriptor_bytes: self.local_record.len(),
                network,
                socks: self.socks_listener.is_some(),
                http_proxy: self.http_listener.is_some(),
                sam: self.sam_listener.is_some(),
                i2cp: self.i2cp_listener.is_some(),
                tcp_client_forwards,
                tcp_server_forwards,
                udp_forwarders: self.udp_listeners.len(),
                address_book_entries: self.address_book.local().len()
                    + self.address_book.subscriptions().len(),
                ssu2_enabled: self.ssu2.is_some(),
                floodfill: floodfill_metrics.enabled,
                netdb_floodfills,
                netdb_leasesets,
                floodfill_records: floodfill_metrics.stored_leases,
                floodfill_forwarded: floodfill_metrics.stores_forwarded,
                floodfill_lookups,
                floodfill_rate_limited: floodfill_metrics.rate_limited,
            });
        }
        Ok(self.events.iter().count())
    }

    /// Poll until `condition` becomes true or `timeout` elapses.
    pub fn run_until(
        &mut self,
        timeout: Duration,
        mut condition: impl FnMut(&Self) -> bool,
    ) -> Result<bool, LiveError> {
        let start = Instant::now();
        loop {
            if condition(self) {
                return Ok(true);
            }
            if start.elapsed() >= timeout {
                return Ok(false);
            }
            let _ = self.poll_once(Duration::from_millis(10))?;
        }
    }

    pub fn send_i2np(&mut self, peer: RouterHash, message: &Message<'_>) -> Result<(), LiveError> {
        if !self.is_trusted_router(&peer) {
            return Err(LiveError::Untrusted);
        }
        let wall = self.wall()?;
        if self.config.trust_hidden
            && message.kind() == Kind::DatabaseStore
            && let Payload::Store(store) = message.decode(wall)?
            && store.key.as_bytes() == self.identity().as_bytes()
        {
            return Err(LiveError::HiddenRouter);
        }
        let handle = if let Some(conn_id) = self.by_peer.get(&peer).copied() {
            self.connections
                .get(&conn_id)
                .filter(|connection| matches!(connection.state, State::Data { .. }))
                .and_then(|connection| connection.handle)
                .ok_or(LiveError::NotConnected)?
        } else {
            self.ssu2_handle(&peer).ok_or(LiveError::NotConnected)?
        };
        match self.engine.enqueue(handle, message, wall) {
            Ok(()) => {}
            Err(EngineError::Transport(ManagerError::Stale)) => {
                if let Some(conn_id) = self.by_peer.get(&peer).copied() {
                    self.by_peer.remove(&peer);
                    if let Some(connection) = self.connections.remove(&conn_id) {
                        self.close_connection(connection);
                    }
                }
                return Err(LiveError::NotConnected);
            }
            Err(EngineError::Transport(ManagerError::Expired)) => {
                return Err(LiveError::NotConnected);
            }
            Err(error) => return Err(error.into()),
        }
        self.pump_outbound()
    }

    pub fn send_data(
        &mut self,
        peer: RouterHash,
        id: MessageId,
        payload: &[u8],
    ) -> Result<(), LiveError> {
        let wall = self.wall()?;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let mut body = Vec::with_capacity(4 + payload.len());
        body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        body.extend_from_slice(payload);
        let message = Message::new(Kind::Data, id, expires, &body)?;
        self.send_i2np(peer, &message)
    }

    /// Stop accepting, disconnect all NTCP2 sessions and close control sockets.
    pub fn shutdown(mut self) {
        let _ = self.save_local_destinations();
        if let Ok(wall) = self.wall() {
            let _ = self.engine.save_cache(wall);
        }
        if self.config.persist_profiles {
            let _ = self.engine.save_profiles();
        }
        if self.config.persist_addressbook {
            let _ = self.save_address_book();
        }
        let connections: Vec<Connection> = std::mem::take(&mut self.connections)
            .into_values()
            .collect();
        for connection in connections {
            self.close_connection(connection);
        }
        self.listener = None;
        self.control_conns.clear();
        self.control_tls_conns.clear();
        self.control_tls_listener = None;
        self.control_tls_config = None;
        self.web_console = None;
        self.web_conns.clear();
        self.torrent_servers.clear();
        self.torrent_conns.clear();
        self.torrent_tunnels.clear();
        self.torrent_tracker_tasks.clear();
        self.torrent_peer_tasks.clear();
        self.torrent_inbound_tasks.clear();
        self.torrent_magnet_tasks.clear();
        self.torrent_datagrams.clear();
        self.shutdown_torrent_dht();
        self.client_conns.clear();
        self.sam_sessions.clear();
        self.socks_listener = None;
        self.http_listener = None;
        self.sam_listener = None;
        self.i2cp_listener = None;
        self.bob_listener = None;
        self.bob_destinations.clear();
        self.bob_proxy_listeners.clear();
        self.tcp_forwards.clear();
        self.udp_listeners.clear();
        self.sam_udp = None;
        self.tcp_forwarder.shutdown();
        self.udp_forwarder.shutdown();
        if let Some(mut ntp) = self.ntp.take() {
            ntp.supervisor.stop();
        }
        self.ssu2 = None;
        self.nat_shutdown();
        self.engine.shutdown();
    }
}

impl LiveNode {
    fn bob_dummy_listen(&self) -> SocketAddr {
        for port in 1..=65535u16 {
            let address = SocketAddr::from(([0, 0, 0, 0], port));
            let used = self.tcp_forwards.keys().any(|id| {
                self.tcp_forwarder
                    .forward(*id)
                    .is_some_and(|config| config.listen == address)
            });
            if !used {
                return address;
            }
        }
        SocketAddr::from(([0, 0, 0, 0], 1))
    }

    fn register_bob_inbound_forward(
        &mut self,
        nickname: &str,
        listen: SocketAddr,
        local_destination: Hash32,
    ) -> Result<u16, LiveError> {
        let mut listener = TcpListener::bind(listen)?;
        let actual = listener.local_addr()?;
        let name = format!("bob:in:{}", &nickname[..nickname.len().min(48)]);
        let config = ForwardConfig {
            name,
            listen: actual,
            target: TcpTunnelTarget::Local(actual),
            max_connections: 16,
            allowed_peers: None,
        };
        let id = self
            .tcp_forwarder
            .register(config)
            .map_err(|_| LiveError::Config)?;
        let token = Token(TOKEN_FORWARD_BASE + usize::from(id));
        if self
            .poll
            .registry()
            .register(&mut listener, token, Interest::READABLE)
            .is_err()
        {
            self.tcp_forwarder.remove(id);
            return Err(LiveError::Config);
        }
        self.tcp_forwards.insert(
            id,
            TcpForwardListener {
                listener: Some(listener),
                local_destination,
                target: TcpForwardTarget::BobInbound,
            },
        );
        Ok(id)
    }

    fn register_bob_server_forward(
        &mut self,
        nickname: &str,
        local_destination: Hash32,
        target: SocketAddr,
        quiet: bool,
    ) -> Result<u16, LiveError> {
        let name = format!("bob:out:{}", &nickname[..nickname.len().min(47)]);
        let config = ForwardConfig {
            name,
            listen: self.bob_dummy_listen(),
            target: TcpTunnelTarget::Local(target),
            max_connections: 16,
            allowed_peers: None,
        };
        let id = self
            .tcp_forwarder
            .register(config)
            .map_err(|_| LiveError::Config)?;
        self.tcp_forwards.insert(
            id,
            TcpForwardListener {
                listener: None,
                local_destination,
                target: TcpForwardTarget::BobServer { target, quiet },
            },
        );
        Ok(id)
    }

    fn register_bob_proxy(
        &mut self,
        nickname: &str,
        listen: SocketAddr,
        local_destination: Hash32,
        kind: client::ServiceKind,
    ) -> Result<u16, LiveError> {
        let mut listener = TcpListener::bind(listen)?;
        let id = self.next_bob_proxy;
        if id == 0 || usize::from(id) >= MAX_BOB_PROXY {
            return Err(LiveError::Capacity);
        }
        if self.bob_proxy_listeners.contains_key(&id) {
            return Err(LiveError::Capacity);
        }
        let token = Token(TOKEN_BOB_PROXY_BASE + usize::from(id));
        self.poll
            .registry()
            .register(&mut listener, token, Interest::READABLE)?;
        self.bob_proxy_listeners.insert(
            id,
            BobProxyRuntime {
                listener,
                local_destination,
                kind,
                nickname: nickname.to_owned(),
            },
        );
        self.next_bob_proxy = id.wrapping_add(1);
        if self.next_bob_proxy == 0 {
            self.next_bob_proxy = 1;
        }
        Ok(id)
    }

    fn cleanup_bob_runtime(&mut self, forward_ids: &[u16], proxy_id: Option<u16>) {
        for id in forward_ids {
            if let Some(mut forward) = self.tcp_forwards.remove(id)
                && let Some(listener) = forward.listener.as_mut()
            {
                let _ = self.poll.registry().deregister(listener);
            }
            self.tcp_forwarder.remove(*id);
        }
        if let Some(id) = proxy_id
            && let Some(mut proxy) = self.bob_proxy_listeners.remove(&id)
        {
            let _ = self.poll.registry().deregister(&mut proxy.listener);
        }
    }

    fn bob_status_of(&self, nickname: &str, destination: &BobLiveDestination) -> BobTunnelStatus {
        let standard = destination.tunnel_type == TunnelType::Standard;
        let proxy_started = destination.proxy_id.is_some();
        BobTunnelStatus {
            nickname: nickname.to_owned(),
            in_host: destination.in_host.clone(),
            in_port: destination.in_port,
            out_host: destination.out_host.clone(),
            out_port: destination.out_port,
            quiet: destination.quiet,
            keys: self.local_destinations.contains_key(&destination.hash),
            running: destination.active && standard,
            starting: destination.active && !standard,
            proxy_type: if proxy_started {
                destination.tunnel_type.proxy_name().to_owned()
            } else {
                String::new()
            },
            proxy_started,
        }
    }

    fn bob_resolve_identity(&mut self, name: &str, local_only: bool) -> Result<Vec<u8>, String> {
        let mut hash = None;
        if let Ok(Some(destination)) = self.address_book.resolve(name) {
            hash = Some(Hash32::from_bytes(*destination.as_bytes()));
        } else if let Ok(Some(blinded)) = self.address_book.resolve_b33(name) {
            hash = self.blinded_destination_resolved(&blinded);
        } else if let Ok(destination) = decode_destination(name) {
            hash = Some(Hash32::from_bytes(*destination.as_bytes()));
        }
        let Some(hash) = hash else {
            return Err("Address Not found".to_owned());
        };
        if let Some(local) = self.local_destinations.get(&hash) {
            return Ok(local.keys.identity().to_bytes());
        }
        if let Some(remote) = self.remote_destinations.get(&hash)
            && !remote.identity.is_empty()
        {
            return Ok(remote.identity.clone());
        }
        if let Ok(wall) = self.wall()
            && let Ok(Some(raw)) = self.engine.get_lease_set(hash, wall)
            && let Ok(set) = LeaseSet::parse(STANDARD, &raw)
        {
            return Ok(set.identity().to_bytes());
        }
        if local_only {
            Err("Local LeaseSet Not found".to_owned())
        } else {
            let _ = self.lookup_leaseset(hash);
            Err("LeaseSet Not found".to_owned())
        }
    }
}

impl BobBackend for LiveNode {
    fn generate_keys(&mut self) -> Result<(Vec<u8>, Vec<u8>), String> {
        let keys =
            PrivateKeys::generate(KeyRole::Destination).map_err(|_| "key generation failed")?;
        let public = keys.identity().to_bytes();
        let mut secret = [0u8; PrivateKeys::SERIALIZED_LEN];
        keys.write_secret(&mut secret);
        let private = secret.to_vec();
        secret.fill(0);
        Ok((public, private))
    }

    fn lookup(&mut self, name: &str, local_only: bool) -> Result<Vec<u8>, String> {
        self.bob_resolve_identity(name, local_only)
    }

    fn ping(&mut self, name: &str) -> Result<String, String> {
        let identity = self.bob_resolve_identity(name, false)?;
        let parsed = IdentityEx::from_bytes(&identity).map_err(|_| "Address Not found")?;
        let hash = Hash32::from_bytes(*parsed.0.ident_hash().as_bytes());
        let b32 = b32_destination(hash).map_err(|_| "Address Not found")?;
        Ok(format!("pong from {b32}: time=0 ms"))
    }

    fn start(&mut self, request: &StartRequest) -> Result<(), String> {
        let keys = PrivateKeys::from_bytes(KeyRole::Destination, &request.keys)
            .map_err(|_| "invalid keys".to_owned())?;
        let hash = Hash32::from_bytes(*keys.identity().ident_hash().as_bytes());
        if let Some(existing) = self.bob_destinations.get(&request.nickname)
            && existing.hash != hash
        {
            return Err("Nickname already exists with different keys".to_owned());
        }
        let mut newly_created = false;
        match self.local_destinations.entry(hash) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                let encryption =
                    X25519Private::generate().map_err(|_| "entropy unavailable".to_owned())?;
                let listener = Listener::new(X25519Private::from_bytes(&encryption.to_bytes()));
                entry.insert(LocalDestination {
                    keys,
                    encryption,
                    listener,
                    sessions: Table::default(),
                    nickname: Some(request.nickname.clone()),
                    transient: false,
                });
                if self.save_local_destinations().is_err() {
                    self.local_destinations.remove(&hash);
                    return Err("cannot save destination".to_owned());
                }
                newly_created = true;
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                if entry.get().nickname.is_none() {
                    entry.get_mut().nickname = Some(request.nickname.clone());
                }
            }
        }
        // Stop an inactive previous instance with the same nickname before
        // rebuilding its listeners.
        let mut old_forwards = Vec::new();
        let mut old_proxy = None;
        if let Some(mut previous) = self.bob_destinations.remove(&request.nickname) {
            old_forwards.append(&mut previous.forward_ids);
            old_proxy = previous.proxy_id.take();
        }
        self.cleanup_bob_runtime(&old_forwards, old_proxy);

        let mut forward_ids = Vec::new();
        let mut proxy_id = None;
        let setup = (|| -> Result<(), LiveError> {
            match request.tunnel_type {
                TunnelType::Standard => {
                    if request.in_port != 0 {
                        let ip = if request.in_host.is_empty() {
                            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                        } else {
                            request
                                .in_host
                                .parse::<IpAddr>()
                                .map_err(|_| LiveError::Address)?
                        };
                        let listen = SocketAddr::new(ip, request.in_port);
                        forward_ids.push(self.register_bob_inbound_forward(
                            &request.nickname,
                            listen,
                            hash,
                        )?);
                    }
                    if request.out_port != 0 && !request.out_host.is_empty() {
                        let ip = request
                            .out_host
                            .parse::<IpAddr>()
                            .map_err(|_| LiveError::Address)?;
                        let target = SocketAddr::new(ip, request.out_port);
                        forward_ids.push(self.register_bob_server_forward(
                            &request.nickname,
                            hash,
                            target,
                            request.quiet,
                        )?);
                    }
                }
                TunnelType::Socks | TunnelType::HttpProxy => {
                    if request.in_port == 0 {
                        return Err(LiveError::Address);
                    }
                    let ip = if request.in_host.is_empty() {
                        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                    } else {
                        request
                            .in_host
                            .parse::<IpAddr>()
                            .map_err(|_| LiveError::Address)?
                    };
                    let kind = if request.tunnel_type == TunnelType::Socks {
                        client::ServiceKind::Socks
                    } else {
                        client::ServiceKind::Http
                    };
                    proxy_id = Some(self.register_bob_proxy(
                        &request.nickname,
                        SocketAddr::new(ip, request.in_port),
                        hash,
                        kind,
                    )?);
                }
            }
            Ok(())
        })();
        if let Err(error) = setup {
            self.cleanup_bob_runtime(&forward_ids, proxy_id);
            if newly_created {
                self.local_destinations.remove(&hash);
                let _ = self.save_local_destinations();
            }
            return Err(format!("cannot start tunnel: {error}"));
        }
        self.bob_destinations.insert(
            request.nickname.clone(),
            BobLiveDestination {
                hash,
                in_host: request.in_host.clone(),
                in_port: request.in_port,
                out_host: request.out_host.clone(),
                out_port: request.out_port,
                quiet: request.quiet,
                active: true,
                tunnel_type: request.tunnel_type,
                forward_ids,
                proxy_id,
            },
        );
        Ok(())
    }

    fn stop(&mut self, nickname: &str) -> Result<(), String> {
        let Some(mut destination) = self.bob_destinations.remove(nickname) else {
            return Err("tunnel not found".to_owned());
        };
        let forwards: Vec<u16> = std::mem::take(&mut destination.forward_ids);
        let proxy = destination.proxy_id.take();
        self.cleanup_bob_runtime(&forwards, proxy);
        destination.active = false;
        self.bob_destinations
            .insert(nickname.to_owned(), destination);
        Ok(())
    }

    fn remove(&mut self, nickname: &str) -> Result<(), String> {
        let _ = self.stop(nickname);
        let Some(destination) = self.bob_destinations.remove(nickname) else {
            return Ok(());
        };
        if !self.destination_in_use(destination.hash)
            && let Some(local) = self.local_destinations.remove(&destination.hash)
        {
            if !local.transient && self.save_local_destinations().is_err() {
                self.local_destinations.insert(destination.hash, local);
            } else {
                self.destination_pools.remove(&destination.hash);
                self.stream_policies.remove(&destination.hash);
                self.leaseset_published.remove(&destination.hash);
                self.leaseset_withdrawn.remove(&destination.hash);
                self.destination_sessions
                    .retain(|(local, _), _| *local != destination.hash);
                self.destination_session_runtime
                    .retain(|(local, _), _| *local != destination.hash);
            }
        }
        Ok(())
    }

    fn has_destination(&self, nickname: &str) -> bool {
        self.bob_destinations.contains_key(nickname)
    }

    fn destination_status(&self, nickname: &str) -> Option<BobTunnelStatus> {
        self.bob_destinations
            .get(nickname)
            .map(|destination| self.bob_status_of(nickname, destination))
    }

    fn destination_keys(&self, nickname: &str) -> Option<Vec<u8>> {
        let destination = self.bob_destinations.get(nickname)?;
        let local = self.local_destinations.get(&destination.hash)?;
        let mut secret = [0u8; PrivateKeys::SERIALIZED_LEN];
        local.keys.write_secret(&mut secret);
        let out = secret.to_vec();
        secret.fill(0);
        Some(out)
    }

    fn statuses(&self) -> Vec<BobTunnelStatus> {
        self.bob_destinations
            .iter()
            .map(|(nickname, destination)| self.bob_status_of(nickname, destination))
            .collect()
    }
}

#[cfg(test)]
mod config_format_tests {
    use super::{
        format_config_file, refill_stream_budget, select_closest_floodfills,
        should_replace_ntcp2_connection, subscription_response_body, zombie_cleanup_allowed,
    };
    use ghosts_i2p_core::config::{ParseLimits, RouterConfig};
    use std::time::Duration;

    #[test]
    fn remote_lease_expiry_filters_stale_targets() {
        use super::RemoteLeaseInfo;
        use ghosts_i2p_core::{
            time::Timestamp,
            wire::{RouterHash, TunnelId},
        };
        let gateway = RouterHash::from_bytes([7; 32]);
        let info = RemoteLeaseInfo {
            key: [1; 32],
            leases: vec![
                (gateway, TunnelId::new(1), Timestamp::from_millis(1_001)),
                (
                    RouterHash::from_bytes([8; 32]),
                    TunnelId::new(2),
                    Timestamp::from_millis(999),
                ),
            ],
            identity: Vec::new(),
        };
        let active = info.usable_leases(Timestamp::from_millis(1000));
        assert_eq!(active, vec![(gateway, TunnelId::new(1))]);
        assert_eq!(
            info.first_usable_lease(Timestamp::from_millis(1000)),
            Some((gateway, TunnelId::new(1)))
        );
        assert!(info.usable_leases(Timestamp::from_millis(1001)).is_empty());
        assert_eq!(info.first_usable_lease(Timestamp::from_millis(1001)), None);
    }

    #[test]
    fn floodfill_selection_orders_xor_distance_and_filters_caps() {
        use ghosts_i2p_core::wire::{Hash32, RouterHash};
        let target = Hash32::from_bytes([0; 32]);
        let near = RouterHash::from_bytes([1; 32]);
        let far = RouterHash::from_bytes([0xff; 32]);
        let non_floodfill = RouterHash::from_bytes([0; 32]);
        let ordered = select_closest_floodfills(
            target,
            vec![(far, true), (non_floodfill, false), (near, true)],
        );
        assert_eq!(ordered, vec![near, far]);
        // A different target flips the XOR ordering.
        let target = Hash32::from_bytes([0xff; 32]);
        let ordered = select_closest_floodfills(target, vec![(near, true), (far, true)]);
        assert_eq!(ordered, vec![far, near]);
    }

    #[test]
    fn duplicate_ntcp2_connection_preference_is_complementary() {
        use ghosts_i2p_core::wire::RouterHash;
        let low = RouterHash::from_bytes([1; 32]);
        let high = RouterHash::from_bytes([2; 32]);
        // The lower router hash keeps outbound and the higher keeps inbound,
        // so simultaneous cross-connections converge on one link.
        assert!(!should_replace_ntcp2_connection(low, high, true, false));
        assert!(should_replace_ntcp2_connection(low, high, false, true));
        assert!(should_replace_ntcp2_connection(high, low, true, false));
        assert!(!should_replace_ntcp2_connection(high, low, false, true));
        // Same-direction duplicates always keep the existing connection.
        assert!(!should_replace_ntcp2_connection(low, high, true, true));
        assert!(!should_replace_ntcp2_connection(low, high, false, false));
    }

    #[test]
    fn format_config_file_preserves_public_host_and_external_port() {
        let config = RouterConfig::load(
            "port=14567\nhost=8.8.8.8:51777\nfloodfill=true\n",
            &[],
            ParseLimits::default(),
        )
        .unwrap();
        let text = format_config_file(&config).unwrap();
        assert!(text.contains("host=8.8.8.8:51777\n"), "{text}");
        assert_eq!(config.host_port, Some(51_777));
        assert!(text.contains("floodfill=true\n"), "{text}");
    }

    #[test]
    fn config_serialization_preserves_reseed_settings() {
        let config = RouterConfig::load(
            "certsdir=/tmp/ghosts-i2p-certs\nconf=/tmp/ghosts-i2p-main.conf\nfamily=\nservice=true\nreservedrange=false\ninsomnia=true\nclose=minimize\nopenbsd.pledge_file=/tmp/pledge\nopenbsd.unveil_file=/tmp/unveil\nopenbsd.unveil_enabled=false\nopenbsd.pledge_enabled=false\nunix.handle_sigtstp=true\nfloodfill=false\nhost=8.8.8.8\naddress4=127.0.0.1\nifname=eth0\nifname4=eth0\nifname6=eth1\nnat=false\nstan=true\ndaemon=false\ntunconf=/tmp/tunnels.conf\ntunnelsdir=/tmp/tunnels.d\nreseed.file=https://reseed.example/i2pseeds.su3\nreseed.zipfile=/tmp/reseed.zip\nreseed.proxy=http://127.0.0.1:8080\nreseed.threshold=17\nreseed.followredirect=true\nreseed.urls=https://a.example/x.su3,https://b.example/y.su3\nreseed.yggurls=http://[324:71e:281a:9ed3::ace]:7070/,http://[301:65b9:c7cd:9a36::1]:18801/\nlogfile=/tmp/ghosts-i2p.log\nlogclftime=true\nlog=file\npidfile=/tmp/ghosts-i2p.pid\nlimits.coresize=1024\nlimits.openfiles=4096\nlimits.zombies=12.5\nupnp.enabled=true\nupnp.name=Ghosts-I2P UPnP\naddressbook.enabled=false\naddressbook.defaulturl=http://default.i2p/hosts.txt\naddressbook.subscriptions=http://sub1.i2p/hosts.txt,http://sub2.i2p/hosts.txt\naddressbook.hostsfile=/tmp/hosts.txt\nsam.enabled=false\nsam.address=127.0.0.2\nsam.port=7657\nsam.portudp=7658\ni2cp.enabled=true\ni2cp.address=127.0.0.3\ni2cp.port=7655\nsam.singlethread=true\ni2cp.singlethread=true\ni2cp.inboundlimit=128\ni2cp.outboundlimit=256\ni2pcontrol.enabled=true\ni2pcontrol.address=127.0.0.4\ni2pcontrol.port=7651\ni2pcontrol.password=test-control-password\ni2pcontrol.cert=/tmp/control.crt.pem\ni2pcontrol.key=/tmp/control.key.pem\nhttpproxy.enabled=true\nhttpproxy.address=127.0.0.5\nhttpproxy.port=4445\nsocksproxy.enabled=true\nsocksproxy.address=127.0.0.6\nsocksproxy.port=4448\nhttp.enabled=true\nhttp.address=127.0.0.7\nhttp.port=7071\nhttp.auth=true\nhttp.user=console-user\nhttp.pass=console-password\nhttp.strictheaders=true\nhttp.hostname=console.local\nhttp.webroot=/console\nhttp.lang=english\nhttp.showTotalTCSR=true\nhttp.theme=dark\nhttpproxy.signaturetype=7\nhttpproxy.i2cp.leaseSetType=3\nhttpproxy.i2cp.leaseSetEncType=4,0\nhttpproxy.i2cp.leaseSetPrivKey=\nsocksproxy.signaturetype=7\nsocksproxy.i2cp.leaseSetType=3\nsocksproxy.i2cp.leaseSetEncType=4,0\nsocksproxy.i2cp.leaseSetPrivKey=\nhttpproxy.keys=transient-proxy\nhttpproxy.outproxy=http://outproxy.i2p:4444\nsocksproxy.keys=transient-proxy\nsocksproxy.outproxy.enabled=true\nsocksproxy.outproxy=127.0.0.10\nsocksproxy.outproxyport=9055\nhttpproxy.addresshelper=true\nhttpproxy.senduseragent=false\nhttpproxy.inbound.length=3\nhttpproxy.outbound.length=4\nhttpproxy.inbound.quantity=6\nhttpproxy.outbound.quantity=7\nhttpproxy.inbound.lengthVariance=1\nhttpproxy.outbound.lengthVariance=-1\nhttpproxy.latency.min=10\nhttpproxy.latency.max=500\nhttpproxy.i2p.streaming.maxOutboundSpeed=1000000\nhttpproxy.i2p.streaming.maxInboundSpeed=2000000\nhttpproxy.i2p.streaming.profile=2\nhttpproxy.i2p.streaming.maxWindowSize=256\nhttpproxy.i2cp.closeIdleTime=12345\nhttpproxy.i2cp.newDestOnResume=true\nsocksproxy.inbound.length=2\nsocksproxy.outbound.length=5\nsocksproxy.inbound.quantity=4\nsocksproxy.outbound.quantity=5\nsocksproxy.inbound.lengthVariance=0\nsocksproxy.outbound.lengthVariance=1\nsocksproxy.latency.min=0\nsocksproxy.latency.max=1000\nsocksproxy.i2p.streaming.maxOutboundSpeed=3000000\nsocksproxy.i2p.streaming.maxInboundSpeed=4000000\nsocksproxy.i2p.streaming.profile=1\nsocksproxy.i2p.streaming.maxWindowSize=128\nsocksproxy.i2cp.closeIdleTime=99\nsocksproxy.i2cp.newDestOnResume=false\nshareddest.inbound.length=2\nshareddest.outbound.length=3\nshareddest.inbound.quantity=4\nshareddest.outbound.quantity=5\nshareddest.i2cp.leaseSetType=3\nshareddest.i2cp.leaseSetEncType=4\nshareddest.i2p.streaming.profile=2\nntcp2.enabled=false\nntcp2.published=false\nntcp2.port=14567\nntcp2.addressv6=2001:db8::1\nntcp2.version=2\nntcp2.proxy=socks5://127.0.0.9:1080\nssu2.enabled=true\nssu2.published=false\nssu2.port=14568\nssu2.mtu4=1400\nssu2.mtu6=1420\nssu2.firewalled4=true\nssu2.firewalled6=true\nssu2.version=2\nssu2.proxy=socks5://127.0.0.9:1080\nprecomputation.elgamal=false\ntrust.family=\nmeshnets.yggdrasil=false\nmeshnets.yggaddress=324::1",
            &[],
            ParseLimits::default(),
        )
        .unwrap();
        let text = format_config_file(&config).unwrap();
        assert!(text.contains("certsdir=/tmp/ghosts-i2p-certs\n"));
        assert!(text.contains(
            "conf=/tmp/ghosts-i2p-main.conf\nfamily=\nservice=true\nreservedrange=false\ninsomnia=true\nclose=minimize\nopenbsd.pledge_file=/tmp/pledge\nopenbsd.unveil_file=/tmp/unveil\nopenbsd.unveil_enabled=false\nopenbsd.pledge_enabled=false\nunix.handle_sigtstp=true\nfloodfill=false\n"
        ));
        assert!(text.contains("host=8.8.8.8\n"));
        assert!(text.contains("address4=127.0.0.1\n"));
        assert!(text.contains("ifname=eth0\nifname4=eth0\nifname6=eth1\n"));
        assert!(text.contains("nat=false\n"));
        assert!(text.contains("stan=true\n"));
        assert!(text.contains("daemon=false\n"));
        assert!(text.contains("tunconf=/tmp/tunnels.conf\n"));
        assert!(text.contains("tunnelsdir=/tmp/tunnels.d\n"));
        assert!(text.contains("reseed.file=https://reseed.example/i2pseeds.su3\n"));
        assert!(text.contains("reseed.zipfile=/tmp/reseed.zip\n"));
        assert!(text.contains("reseed.proxy=http://127.0.0.1:8080\n"));
        assert!(text.contains("reseed.threshold=17\n"));
        assert!(text.contains("reseed.followredirect=true\n"));
        assert!(text.contains("reseed.urls=https://a.example/x.su3,https://b.example/y.su3\n"));
        assert!(text.contains(
            "reseed.yggurls=http://[324:71e:281a:9ed3::ace]:7070/,http://[301:65b9:c7cd:9a36::1]:18801/\n"
        ));
        assert!(text.contains("logfile=/tmp/ghosts-i2p.log\n"));
        assert!(text.contains("logclftime=true\n"));
        assert!(text.contains("log=file\n"));
        assert!(text.contains("pidfile=/tmp/ghosts-i2p.pid\n"));
        assert!(text.contains("limits.coresize=1024\n"));
        assert!(text.contains("limits.openfiles=4096\n"));
        assert!(text.contains("limits.zombies=12.5\n"));
        assert!(text.contains("upnp.enabled=true\n"));
        assert!(text.contains("upnp.name=Ghosts-I2P UPnP\n"));
        assert!(text.contains("addressbook.enabled=false\n"));
        assert!(text.contains("addressbook.defaulturl=http://default.i2p/hosts.txt\n"));
        assert!(text.contains(
            "addressbook.subscriptions=http://sub1.i2p/hosts.txt,http://sub2.i2p/hosts.txt\n"
        ));
        assert!(text.contains("addressbook.hostsfile=/tmp/hosts.txt\n"));
        assert!(text.contains(
            "sam.enabled=false\nsam.address=127.0.0.2\nsam.port=7657\nsam.portudp=7658\n"
        ));
        assert!(text.contains("i2cp.enabled=true\ni2cp.address=127.0.0.3\ni2cp.port=7655\n"));
        assert!(text.contains(
            "sam.singlethread=true\ni2cp.singlethread=true\ni2cp.inboundlimit=128\ni2cp.outboundlimit=256\n"
        ));
        assert!(text.contains(
            "i2pcontrol.enabled=true\ni2pcontrol.address=127.0.0.4\ni2pcontrol.port=7651\ni2pcontrol.password=test-control-password\ni2pcontrol.cert=/tmp/control.crt.pem\ni2pcontrol.key=/tmp/control.key.pem\n"
        ));
        assert!(text.contains(
            "httpproxy.enabled=true\nhttpproxy.address=127.0.0.5\nhttpproxy.port=4445\nsocksproxy.enabled=true\nsocksproxy.address=127.0.0.6\nsocksproxy.port=4448\n"
        ));
        assert!(text.contains(
            "http.enabled=true\nhttp.address=127.0.0.7\nhttp.port=7071\nhttp.auth=true\nhttp.user=console-user\nhttp.pass=console-password\nhttp.strictheaders=true\nhttp.hostname=console.local\nhttp.webroot=/console\n"
        ));
        assert!(text.contains(
            "httpproxy.signaturetype=7\nhttpproxy.i2cp.leaseSetType=3\nhttpproxy.i2cp.leaseSetEncType=4,0\nhttpproxy.i2cp.leaseSetPrivKey=\nsocksproxy.signaturetype=7\nsocksproxy.i2cp.leaseSetType=3\nsocksproxy.i2cp.leaseSetEncType=4,0\nsocksproxy.i2cp.leaseSetPrivKey=\n"
        ));
        assert!(text.contains("http.lang=english\nhttp.showTotalTCSR=true\nhttp.theme=dark\n"));
        assert!(text.contains("httpproxy.keys=transient-proxy\n"));
        assert!(text.contains("socksproxy.keys=transient-proxy\n"));
        assert!(text.contains(
            "socksproxy.outproxy.enabled=true\nsocksproxy.outproxy=127.0.0.10\nsocksproxy.outproxyport=9055\n"
        ));
        assert!(text.contains(
            "httpproxy.inbound.length=3\nhttpproxy.outbound.length=4\nhttpproxy.inbound.quantity=6\nhttpproxy.outbound.quantity=7\nhttpproxy.inbound.lengthVariance=1\nhttpproxy.outbound.lengthVariance=-1\nhttpproxy.latency.min=10\nhttpproxy.latency.max=500\nhttpproxy.i2p.streaming.maxOutboundSpeed=1000000\nhttpproxy.i2p.streaming.maxInboundSpeed=2000000\nhttpproxy.i2p.streaming.profile=2\nhttpproxy.i2p.streaming.maxWindowSize=256\n"
        ));
        assert!(text.contains(
            "socksproxy.inbound.length=2\nsocksproxy.outbound.length=5\nsocksproxy.inbound.quantity=4\nsocksproxy.outbound.quantity=5\nsocksproxy.inbound.lengthVariance=0\nsocksproxy.outbound.lengthVariance=1\nsocksproxy.latency.min=0\nsocksproxy.latency.max=1000\nsocksproxy.i2p.streaming.maxOutboundSpeed=3000000\nsocksproxy.i2p.streaming.maxInboundSpeed=4000000\nsocksproxy.i2p.streaming.profile=1\nsocksproxy.i2p.streaming.maxWindowSize=128\n"
        ));
        assert!(text.contains(
            "httpproxy.i2cp.closeIdleTime=12345\nhttpproxy.i2cp.newDestOnResume=true\nsocksproxy.i2cp.closeIdleTime=99\nsocksproxy.i2cp.newDestOnResume=false\n"
        ));
        assert!(text.contains(
            "shareddest.inbound.length=2\nshareddest.outbound.length=3\nshareddest.inbound.quantity=4\nshareddest.outbound.quantity=5\nshareddest.i2cp.leaseSetType=3\nshareddest.i2cp.leaseSetEncType=4\nshareddest.i2p.streaming.profile=2\n"
        ));
        assert!(text.contains(
            "ntcp2.enabled=false\nntcp2.published=false\nntcp2.port=14567\nntcp2.addressv6=2001:db8::1\nntcp2.version=2\nntcp2.proxy=socks5://127.0.0.9:1080\nssu2.enabled=true\nssu2.published=false\nssu2.port=14568\nssu2.mtu4=1400\nssu2.mtu6=1420\nssu2.firewalled4=true\nssu2.firewalled6=true\nssu2.version=2\nssu2.proxy=socks5://127.0.0.9:1080\n"
        ));
        assert!(text.contains(
            "precomputation.elgamal=false\nmeshnets.yggdrasil=false\nmeshnets.yggaddress=324::1\n"
        ));
        let parsed = RouterConfig::load(&text, &[], ParseLimits::default()).unwrap();
        assert_eq!(parsed.certs_dir, config.certs_dir);
        assert_eq!(parsed.conf, config.conf);
        assert_eq!(parsed.family, config.family);
        assert_eq!(parsed.service, config.service);
        assert_eq!(parsed.reservedrange, config.reservedrange);
        assert_eq!(parsed.insomnia, config.insomnia);
        assert_eq!(parsed.close_action, config.close_action);
        assert_eq!(parsed.openbsd_pledge_file, config.openbsd_pledge_file);
        assert_eq!(parsed.openbsd_unveil_file, config.openbsd_unveil_file);
        assert_eq!(parsed.openbsd_unveil_enabled, config.openbsd_unveil_enabled);
        assert_eq!(parsed.openbsd_pledge_enabled, config.openbsd_pledge_enabled);
        assert_eq!(parsed.unix_handle_sigtstp, config.unix_handle_sigtstp);
        assert_eq!(parsed.floodfill, config.floodfill);
        assert_eq!(parsed.host, config.host);
        assert_eq!(parsed.address4, config.address4);
        assert_eq!(parsed.address6, config.address6);
        assert_eq!(parsed.nat, config.nat);
        assert_eq!(parsed.stan, config.stan);
        assert_eq!(parsed.daemon, config.daemon);
        assert_eq!(parsed.tun_conf, config.tun_conf);
        assert_eq!(parsed.tunnels_dir, config.tunnels_dir);
        assert_eq!(parsed.reseed_file, config.reseed_file);
        assert_eq!(parsed.reseed_zipfile, config.reseed_zipfile);
        assert_eq!(parsed.reseed_proxy, config.reseed_proxy);
        assert_eq!(parsed.reseed_threshold, config.reseed_threshold);
        assert_eq!(parsed.reseed_urls, config.reseed_urls);
        assert_eq!(parsed.reseed_ygg_urls, config.reseed_ygg_urls);
        assert_eq!(parsed.ifname, config.ifname);
        assert_eq!(parsed.ifname4, config.ifname4);
        assert_eq!(parsed.ifname6, config.ifname6);
        assert_eq!(parsed.trust_family, config.trust_family);
        assert_eq!(parsed.ssu2_proxy, config.ssu2_proxy);
        assert_eq!(parsed.precomputation_elgamal, config.precomputation_elgamal);
        assert_eq!(parsed.meshnets_yggdrasil, config.meshnets_yggdrasil);
        assert_eq!(parsed.meshnets_yggaddress, config.meshnets_yggaddress);
        assert_eq!(parsed.log_file, config.log_file);
        assert_eq!(parsed.log_clftime, config.log_clftime);
        assert_eq!(parsed.log_destination, config.log_destination);
        assert_eq!(parsed.pid_file, config.pid_file);
        assert_eq!(parsed.limits_coresize, config.limits_coresize);
        assert_eq!(parsed.limits_openfiles, config.limits_openfiles);
        assert_eq!(parsed.limits_zombies_micros, config.limits_zombies_micros);
        assert!(zombie_cleanup_allowed(0, None));
        assert!(zombie_cleanup_allowed(1_000_000, None));
        assert!(zombie_cleanup_allowed(1_000_000, Some(1_000_000)));
        assert!(!zombie_cleanup_allowed(1_000_001, Some(1_000_000)));
        assert_eq!(parsed.upnp_enabled, config.upnp_enabled);
        assert_eq!(parsed.upnp_name, config.upnp_name);
        assert_eq!(parsed.addressbook_enabled, config.addressbook_enabled);
        assert_eq!(
            parsed.addressbook_default_url,
            config.addressbook_default_url
        );
        assert_eq!(
            parsed.addressbook_subscriptions,
            config.addressbook_subscriptions
        );
        assert_eq!(parsed.addressbook_hostsfile, config.addressbook_hostsfile);
        assert_eq!(parsed.sam_enabled, config.sam_enabled);
        assert_eq!(parsed.sam_address, config.sam_address);
        assert_eq!(parsed.sam_port, config.sam_port);
        assert_eq!(parsed.sam_udp_port, config.sam_udp_port);
        assert_eq!(parsed.bob_enabled, config.bob_enabled);
        assert_eq!(parsed.bob_address, config.bob_address);
        assert_eq!(parsed.bob_port, config.bob_port);
        assert_eq!(parsed.i2cp_enabled, config.i2cp_enabled);
        assert_eq!(parsed.i2cp_address, config.i2cp_address);
        assert_eq!(parsed.i2cp_port, config.i2cp_port);
        assert_eq!(parsed.sam_singlethread, config.sam_singlethread);
        assert_eq!(parsed.i2cp_singlethread, config.i2cp_singlethread);
        assert_eq!(parsed.i2cp_inbound_limit, config.i2cp_inbound_limit);
        assert_eq!(parsed.i2cp_outbound_limit, config.i2cp_outbound_limit);
        assert_eq!(parsed.i2pcontrol_enabled, config.i2pcontrol_enabled);
        assert_eq!(parsed.i2pcontrol_address, config.i2pcontrol_address);
        assert_eq!(parsed.i2pcontrol_port, config.i2pcontrol_port);
        assert_eq!(parsed.i2pcontrol_password, config.i2pcontrol_password);
        assert_eq!(parsed.i2pcontrol_cert, config.i2pcontrol_cert);
        assert_eq!(parsed.i2pcontrol_key, config.i2pcontrol_key);
        assert_eq!(parsed.httpproxy_enabled, config.httpproxy_enabled);
        assert_eq!(parsed.httpproxy_address, config.httpproxy_address);
        assert_eq!(parsed.httpproxy_port, config.httpproxy_port);
        assert_eq!(parsed.socksproxy_enabled, config.socksproxy_enabled);
        assert_eq!(parsed.socksproxy_address, config.socksproxy_address);
        assert_eq!(parsed.socksproxy_port, config.socksproxy_port);
        assert_eq!(parsed.http_enabled, config.http_enabled);
        assert_eq!(parsed.http_address, config.http_address);
        assert_eq!(parsed.http_port, config.http_port);
        assert_eq!(parsed.http_auth, config.http_auth);
        assert_eq!(parsed.http_user, config.http_user);
        assert_eq!(parsed.http_pass, config.http_pass);
        assert_eq!(parsed.http_strict_headers, config.http_strict_headers);
        assert_eq!(parsed.http_hostname, config.http_hostname);
        assert_eq!(parsed.http_webroot, config.http_webroot);
        assert_eq!(parsed.http_lang, config.http_lang);
        assert_eq!(parsed.http_show_total_tcsr, config.http_show_total_tcsr);
        assert_eq!(parsed.http_theme, config.http_theme);
        assert_eq!(
            parsed.httpproxy_signaturetype,
            config.httpproxy_signaturetype
        );
        assert_eq!(
            parsed.httpproxy_lease_set_type,
            config.httpproxy_lease_set_type
        );
        assert_eq!(
            parsed.httpproxy_lease_set_enc_type,
            config.httpproxy_lease_set_enc_type
        );
        assert_eq!(
            parsed.httpproxy_lease_set_priv_key,
            config.httpproxy_lease_set_priv_key
        );
        assert_eq!(parsed.httpproxy_keys, config.httpproxy_keys);
        assert_eq!(parsed.socksproxy_keys, config.socksproxy_keys);
        assert_eq!(
            parsed.socksproxy_outproxy_enabled,
            config.socksproxy_outproxy_enabled
        );
        assert_eq!(parsed.socksproxy_outproxy, config.socksproxy_outproxy);
        assert_eq!(
            parsed.socksproxy_outproxy_port,
            config.socksproxy_outproxy_port
        );
        assert_eq!(parsed.httpproxy_destination, config.httpproxy_destination);
        assert_eq!(
            parsed.httpproxy_close_idle_ms,
            config.httpproxy_close_idle_ms
        );
        assert_eq!(
            parsed.httpproxy_new_dest_on_resume,
            config.httpproxy_new_dest_on_resume
        );
        assert_eq!(parsed.socksproxy_destination, config.socksproxy_destination);
        assert_eq!(
            parsed.socksproxy_close_idle_ms,
            config.socksproxy_close_idle_ms
        );
        assert_eq!(
            parsed.socksproxy_new_dest_on_resume,
            config.socksproxy_new_dest_on_resume
        );
        assert_eq!(parsed.shareddest_destination, config.shareddest_destination);
        assert_eq!(
            parsed.shareddest_lease_set_type,
            config.shareddest_lease_set_type
        );
        assert_eq!(
            parsed.shareddest_lease_set_enc_type,
            config.shareddest_lease_set_enc_type
        );
        assert_eq!(
            parsed.socksproxy_signaturetype,
            config.socksproxy_signaturetype
        );
        assert_eq!(
            parsed.socksproxy_lease_set_type,
            config.socksproxy_lease_set_type
        );
        assert_eq!(
            parsed.socksproxy_lease_set_enc_type,
            config.socksproxy_lease_set_enc_type
        );
        assert_eq!(
            parsed.socksproxy_lease_set_priv_key,
            config.socksproxy_lease_set_priv_key
        );
        assert_eq!(parsed.ntcp2_enabled, config.ntcp2_enabled);
        assert_eq!(parsed.ntcp2_published, config.ntcp2_published);
        assert_eq!(parsed.ntcp2_port, config.ntcp2_port);
        assert_eq!(parsed.ntcp2_addressv6, config.ntcp2_addressv6);
        assert_eq!(parsed.ntcp2_version, config.ntcp2_version);
        assert_eq!(parsed.ssu2_enabled, config.ssu2_enabled);
        assert_eq!(parsed.ssu2_published, config.ssu2_published);
        assert_eq!(parsed.ssu2_port, config.ssu2_port);
        assert_eq!(parsed.ssu2_mtu4, config.ssu2_mtu4);
        assert_eq!(parsed.ssu2_mtu6, config.ssu2_mtu6);
        assert_eq!(parsed.ssu2_firewalled4, config.ssu2_firewalled4);
        assert_eq!(parsed.ssu2_firewalled6, config.ssu2_firewalled6);
        assert_eq!(parsed.ssu2_version, config.ssu2_version);
        assert_eq!(
            parsed.reseed_follow_redirects,
            config.reseed_follow_redirects
        );
    }

    #[test]
    fn addressbook_subscription_response_parsing_is_bounded() {
        let body = b"example.i2p=abc\n";
        let mut plain =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        plain.extend_from_slice(body);
        assert_eq!(
            subscription_response_body(&plain, false).unwrap(),
            Some(body.to_vec())
        );
        assert_eq!(
            subscription_response_body(&plain[..plain.len() - 2], false).unwrap(),
            None
        );

        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(
            subscription_response_body(chunked, false).unwrap(),
            Some(b"hello".to_vec())
        );

        let compressed = ghosts_i2p_core::compression::gzip_stored(b"compressed hosts");
        let mut gzipped = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            compressed.len()
        )
        .into_bytes();
        gzipped.extend_from_slice(&compressed);
        assert_eq!(
            subscription_response_body(&gzipped, false).unwrap(),
            Some(b"compressed hosts".to_vec())
        );

        let not_modified = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(
            subscription_response_body(not_modified, false).unwrap(),
            Some(Vec::new())
        );
        let not_found = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        assert!(subscription_response_body(not_found, false).is_err());
        let oversized = b"HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n";
        assert!(subscription_response_body(oversized, false).is_err());
    }

    #[test]
    fn stream_budget_refills_monotonically_and_caps_at_one_second() {
        assert_eq!(
            refill_stream_budget(0, Duration::from_millis(500), 1000),
            500
        );
        assert_eq!(
            refill_stream_budget(900, Duration::from_millis(500), 1000),
            1000
        );
        assert_eq!(refill_stream_budget(0, Duration::from_secs(10), 1000), 1000);
        assert_eq!(refill_stream_budget(0, Duration::ZERO, 1000), 0);
    }
}
