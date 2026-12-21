//! Local client-service engines and codecs: address book, proxies, SAM,
//! I2CP, forwarders, BOB, torrents and daemon control client.
//!
//! # Overview
//!
//! Applications and desktop programs reach the I2P network through local
//! services. This crate contains bounded, mostly socket-free protocol engines
//! for those services so their parsing, policies and state machines can be
//! tested offline:
//!
//! * Local interfaces: [`sam`], [`i2cp`], [`http_proxy`], [`socks_proxy`],
//!   [`bob`], [`tcp_tunnel`], [`udp_tunnel`].
//! * Name resolution and service lifecycle: [`address_book`], [`manager`].
//! * Torrent service: [`torrent`] plus tracker/peer/DHT/extension/storage
//!   modules.
//! * UI/daemon IPC: [`daemon_client`] decodes control-API snapshots and sends
//!   bounded requests to the daemon's Unix socket from a separate process.
//! * Runtime layout: [`paths`] selects temporary development roots for
//!   `target/` binaries and normal XDG paths for installed binaries.
//!
//! For newcomers: every service engine validates limits and fails closed on
//! malformed client input; live sockets are owned by the root daemon. See the
//! user guide in `docs/guide/client-services.md` and
//! `docs/i2p/client-interfaces.md`.
pub mod address_book;
pub mod bob;
pub mod daemon_client;
pub mod http_proxy;
pub mod i2cp;
pub mod manager;
pub mod paths;
pub mod sam;
pub mod socks_proxy;
pub mod tcp_tunnel;
pub mod torrent;
pub mod torrent_datagram;
pub mod torrent_dht;
pub mod torrent_extensions;
pub mod torrent_http;
pub mod torrent_magnet;
pub mod torrent_peer;
pub mod torrent_rpc;
pub mod torrent_storage;
pub mod torrent_tracker;
pub mod udp_tunnel;
