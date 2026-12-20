//! Bounded I2P datagram-tracker (BEP15-derived) wire codec matching i2pd's
//! outer-action framing: connect request/response, 98-byte announce request,
//! announce response with 32-byte I2P destination-hash peers, and error reply.
use crate::torrent::{
    AnnounceEvent, Error, MAX_TRACKER_INTERVAL_SECS, MAX_TRACKER_PEERS, MIN_TRACKER_INTERVAL_SECS,
    TrackerResponse,
};

pub const DATAGRAM_TRACKER_PROTOCOL_ID: u64 = 0x0417_2710_1980;
pub const DATAGRAM_TRACKER_CONNECT_REQUEST_LEN: usize = 16;
pub const DATAGRAM_TRACKER_ANNOUNCE_REQUEST_LEN: usize = 98;
pub const DATAGRAM_TRACKER_CONNECT_RESPONSE_MIN: usize = 4 + 12;
pub const DATAGRAM_TRACKER_ANNOUNCE_RESPONSE_MIN: usize = 4 + 16;
pub const DATAGRAM_TRACKER_ERROR_MIN: usize = 4 + 4;
pub const MAX_DATAGRAM_TRACKER_PACKET: usize = 64 * 1024;

pub const ACTION_CONNECT: u32 = 0;
pub const ACTION_ANNOUNCE: u32 = 1;
pub const ACTION_ERROR: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatagramTrackerResponse {
    Connect {
        transaction_id: u32,
        connection_id: u64,
        lifetime_seconds: Option<u16>,
    },
    Announce {
        transaction_id: u32,
        response: TrackerResponse,
    },
    Error {
        transaction_id: u32,
        message: String,
    },
}

impl DatagramTrackerResponse {
    pub fn transaction_id(&self) -> u32 {
        match self {
            Self::Connect { transaction_id, .. }
            | Self::Announce { transaction_id, .. }
            | Self::Error { transaction_id, .. } => *transaction_id,
        }
    }
}

fn event_code(event: AnnounceEvent) -> u32 {
    match event {
        AnnounceEvent::None => 0,
        AnnounceEvent::Completed => 1,
        AnnounceEvent::Started => 2,
        AnnounceEvent::Stopped => 3,
    }
}

pub fn encode_datagram_connect_request(
    transaction_id: u32,
) -> [u8; DATAGRAM_TRACKER_CONNECT_REQUEST_LEN] {
    let mut out = [0u8; DATAGRAM_TRACKER_CONNECT_REQUEST_LEN];
    out[..8].copy_from_slice(&DATAGRAM_TRACKER_PROTOCOL_ID.to_be_bytes());
    out[8..12].copy_from_slice(&ACTION_CONNECT.to_be_bytes());
    out[12..16].copy_from_slice(&transaction_id.to_be_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
pub fn encode_datagram_announce_request(
    connection_id: u64,
    transaction_id: u32,
    info_hash: [u8; 20],
    peer_id: [u8; 20],
    downloaded: u64,
    left: u64,
    uploaded: u64,
    event: AnnounceEvent,
    num_want: u32,
    port: u16,
) -> [u8; DATAGRAM_TRACKER_ANNOUNCE_REQUEST_LEN] {
    let mut out = [0u8; DATAGRAM_TRACKER_ANNOUNCE_REQUEST_LEN];
    out[..8].copy_from_slice(&connection_id.to_be_bytes());
    out[8..12].copy_from_slice(&ACTION_ANNOUNCE.to_be_bytes());
    out[12..16].copy_from_slice(&transaction_id.to_be_bytes());
    out[16..36].copy_from_slice(&info_hash);
    out[36..56].copy_from_slice(&peer_id);
    out[56..64].copy_from_slice(&downloaded.to_be_bytes());
    out[64..72].copy_from_slice(&left.to_be_bytes());
    out[72..80].copy_from_slice(&uploaded.to_be_bytes());
    out[80..84].copy_from_slice(&event_code(event).to_be_bytes());
    // 84..88 IP address (zero: not used), 88..92 key (zero: ignored).
    out[92..96].copy_from_slice(&num_want.to_be_bytes());
    out[96..98].copy_from_slice(&port.to_be_bytes());
    out
}

pub fn parse_datagram_tracker_response(input: &[u8]) -> Result<DatagramTrackerResponse, Error> {
    if input.len() > MAX_DATAGRAM_TRACKER_PACKET {
        return Err(Error::Limit);
    }
    if input.len() < 8 {
        return Err(Error::Tracker);
    }
    let action = u32::from_be_bytes(input[..4].try_into().expect("4 bytes"));
    let rest = &input[4..];
    match action {
        ACTION_CONNECT => {
            if rest.len() < 12 {
                return Err(Error::Tracker);
            }
            let transaction_id = u32::from_be_bytes(rest[..4].try_into().expect("4 bytes"));
            let connection_id = u64::from_be_bytes(rest[4..12].try_into().expect("8 bytes"));
            let lifetime_seconds = if rest.len() >= 14 {
                Some(u16::from_be_bytes(
                    rest[12..14].try_into().expect("2 bytes"),
                ))
            } else {
                None
            };
            Ok(DatagramTrackerResponse::Connect {
                transaction_id,
                connection_id,
                lifetime_seconds,
            })
        }
        ACTION_ANNOUNCE => {
            if rest.len() < 16 {
                return Err(Error::Tracker);
            }
            let transaction_id = u32::from_be_bytes(rest[..4].try_into().expect("4 bytes"));
            let interval = u32::from_be_bytes(rest[4..8].try_into().expect("4 bytes"));
            let leechers = u32::from_be_bytes(rest[8..12].try_into().expect("4 bytes"));
            let seeders = u32::from_be_bytes(rest[12..16].try_into().expect("4 bytes"));
            let mut peers = Vec::new();
            for chunk in rest[16..].as_chunks::<32>().0 {
                if chunk.iter().all(|byte| *byte == 0) {
                    break;
                }
                if peers.len() >= MAX_TRACKER_PEERS {
                    return Err(Error::Limit);
                }
                peers.push(*chunk);
            }
            let seconds =
                u64::from(interval).clamp(MIN_TRACKER_INTERVAL_SECS, MAX_TRACKER_INTERVAL_SECS);
            Ok(DatagramTrackerResponse::Announce {
                transaction_id,
                response: TrackerResponse {
                    interval_ms: seconds * 1000,
                    complete: u64::from(seeders),
                    incomplete: u64::from(leechers),
                    peers,
                    ipv4_peers: Vec::new(),
                    error: None,
                },
            })
        }
        ACTION_ERROR => {
            if rest.len() < 4 {
                return Err(Error::Tracker);
            }
            let transaction_id = u32::from_be_bytes(rest[..4].try_into().expect("4 bytes"));
            let text = String::from_utf8_lossy(&rest[4..]);
            let message: String = text.chars().take(256).collect();
            Ok(DatagramTrackerResponse::Error {
                transaction_id,
                message,
            })
        }
        _ => Err(Error::Tracker),
    }
}
