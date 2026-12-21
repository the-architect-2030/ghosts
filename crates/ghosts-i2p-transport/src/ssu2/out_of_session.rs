//! SSU2 out-of-session PeerTest (type 7) and HolePunch (type 11) packets.
//! Uses each router's published SSU2 intro key; no session state is created
//! here. Payloads are decoded with the bounded block codec.
use super::{
    blocks::{self, Block},
    packet::{Error, MAX_BODY, MAX_DATAGRAM},
};
use ghosts_i2p_crypto::symmetric::{
    chacha::{aead_decrypt, aead_encrypt, chacha20_xor_with_counter},
    nonce::noise_nonce,
};
use std::net::SocketAddr;
use zeroize::Zeroizing;

pub const VERSION: u8 = 2;
pub const PEER_TEST: u8 = 7;
pub const HOLE_PUNCH: u8 = 11;
/// Fixed 32-byte out-of-session header plus the 24-byte ciphertext suffix
/// needed for SSU2 header masking (the AEAD tag plus the last 8 payload bytes).
const MIN_DATAGRAM: usize = 32 + 24;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTestPacket {
    pub message: u8,
    pub code: u8,
    pub router_hash: Option<[u8; 32]>,
    pub signed_data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayResponsePacket {
    pub code: u8,
    pub nonce: u32,
    pub timestamp: u32,
    pub version: u8,
    pub endpoint: Option<SocketAddr>,
    pub signature: Vec<u8>,
    pub token: Option<[u8; 8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packets {
    pub kind: u8,
    pub destination_connection: [u8; 8],
    pub source_connection: [u8; 8],
    pub packet_number: u32,
    pub datetime: Option<u32>,
    pub address: Option<SocketAddr>,
    pub peer_test: Option<PeerTestPacket>,
    pub relay_response: Option<RelayResponsePacket>,
}

fn header_mask_half(key: &[u8; 32], nonce: &[u8], bytes: &mut [u8]) {
    let nonce: &[u8; 12] = nonce.try_into().expect("12-byte nonce");
    chacha20_xor_with_counter(key, 1, nonce, bytes);
}

fn xor_header_x(key: &[u8; 32], bytes: &mut [u8]) {
    let zero = [0u8; 12];
    chacha20_xor_with_counter(key, 1, &zero, bytes);
}

#[allow(clippy::too_many_arguments)]
fn encode_inner(
    kind: u8,
    intro_key: &[u8; 32],
    network: u8,
    destination_connection: [u8; 8],
    source_connection: [u8; 8],
    token: [u8; 8],
    packet_number: u32,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    if !(40..=MAX_BODY).contains(&payload.len()) || (kind != PEER_TEST && kind != HOLE_PUNCH) {
        return Err(Error::Length);
    }
    let mut header = [0u8; 16];
    header[..8].copy_from_slice(&destination_connection);
    header[8..12].copy_from_slice(&packet_number.to_be_bytes());
    header[12] = kind;
    header[13] = VERSION;
    header[14] = network;
    header[15] = 0;
    let mut header_x = [0u8; 16];
    header_x[..8].copy_from_slice(&source_connection);
    header_x[8..].copy_from_slice(&token);
    let mut aad = [0u8; 32];
    aad[..16].copy_from_slice(&header);
    aad[16..].copy_from_slice(&header_x);
    let ciphertext = aead_encrypt(
        intro_key,
        &noise_nonce(u64::from(packet_number)),
        &aad,
        payload,
    )
    .map_err(|_| Error::Authentication)?;
    let tail = &ciphertext[ciphertext.len() - 24..];
    let mut masked_header = header;
    header_mask_half(intro_key, &tail[..12], &mut masked_header[..8]);
    header_mask_half(intro_key, &tail[12..], &mut masked_header[8..]);
    let mut masked_x = header_x;
    xor_header_x(intro_key, &mut masked_x);
    let mut out = Vec::with_capacity(32 + ciphertext.len());
    out.extend_from_slice(&masked_header);
    out.extend_from_slice(&masked_x);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Build an encrypted PeerTest packet (messages 5-7). `destination_connection`
/// is the nonce-repeated connection ID used by both directions of the exchange.
pub fn encode_peer_test(
    intro_key: &[u8; 32],
    network: u8,
    destination_connection: [u8; 8],
    source_connection: [u8; 8],
    packet_number: u32,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    encode_inner(
        PEER_TEST,
        intro_key,
        network,
        destination_connection,
        source_connection,
        [0; 8],
        packet_number,
        payload,
    )
}

/// Build an encrypted HolePunch packet. The reference sends a random header
/// token which the receiver ignores.
pub fn encode_hole_punch(
    intro_key: &[u8; 32],
    network: u8,
    destination_connection: [u8; 8],
    source_connection: [u8; 8],
    token: [u8; 8],
    packet_number: u32,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    encode_inner(
        HOLE_PUNCH,
        intro_key,
        network,
        destination_connection,
        source_connection,
        token,
        packet_number,
        payload,
    )
}

/// Decode an encrypted PeerTest or HolePunch packet with the local intro key.
pub fn decode(bytes: &[u8], intro_key: &[u8; 32], network: u8) -> Result<Packets, Error> {
    if !(MIN_DATAGRAM..=MAX_DATAGRAM).contains(&bytes.len()) {
        return Err(Error::Length);
    }
    let ciphertext = &bytes[32..];
    let tail = &ciphertext[ciphertext.len() - 24..];
    let mut header: [u8; 16] = bytes[..16].try_into().expect("header");
    header_mask_half(intro_key, &tail[..12], &mut header[..8]);
    header_mask_half(intro_key, &tail[12..], &mut header[8..]);
    let kind = header[12];
    if (kind != PEER_TEST && kind != HOLE_PUNCH)
        || header[13] != VERSION
        || header[14] != network
        || header[15] != 0
    {
        return Err(Error::Header);
    }
    let mut header_x: [u8; 16] = bytes[16..32].try_into().expect("header x");
    xor_header_x(intro_key, &mut header_x);
    let mut aad = [0u8; 32];
    aad[..16].copy_from_slice(&header);
    aad[16..].copy_from_slice(&header_x);
    let packet_number = u32::from_be_bytes(header[8..12].try_into().expect("number"));
    let plain = Zeroizing::new(
        aead_decrypt(
            intro_key,
            &noise_nonce(u64::from(packet_number)),
            &aad,
            ciphertext,
        )
        .map_err(|_| Error::Authentication)?,
    );
    if plain.is_empty() || plain.len() > MAX_BODY {
        return Err(Error::Length);
    }
    let decoded = blocks::decode(&plain).map_err(|_| Error::Block)?;
    let mut datetime = None;
    let mut address = None;
    let mut peer_test = None;
    let mut relay_response = None;
    for block in decoded {
        match block {
            Block::DateTime(secs) => datetime = Some(secs),
            Block::Address(endpoint) => address = Some(endpoint),
            Block::PeerTest(block) => {
                peer_test = Some(PeerTestPacket {
                    message: block.message,
                    code: block.code,
                    router_hash: block.router_hash,
                    signed_data: block.signed_data.to_vec(),
                });
            }
            Block::RelayResponse(block) => {
                relay_response = Some(RelayResponsePacket {
                    code: block.code,
                    nonce: block.nonce,
                    timestamp: block.timestamp,
                    version: block.version,
                    endpoint: block.endpoint,
                    signature: block.signature.to_vec(),
                    token: block.token,
                });
            }
            Block::Padding(_) => {}
            _ => return Err(Error::Block),
        }
    }
    let destination_connection: [u8; 8] = header[..8].try_into().expect("destination");
    let source_connection: [u8; 8] = header_x[..8].try_into().expect("source");
    Ok(Packets {
        kind,
        destination_connection,
        source_connection,
        packet_number,
        datetime,
        address,
        peer_test,
        relay_response,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssu2::blocks;
    use std::net::{Ipv4Addr, SocketAddr};

    #[test]
    fn short_out_of_session_packets_are_rejected_without_panicking() {
        let key = [7u8; 32];
        for length in 0..=96 {
            let bytes = vec![0u8; length];
            let result = decode(&bytes, &key, 2);
            assert!(result.is_err(), "length={length} must be rejected");
        }
        assert!(decode(&[0u8; MIN_DATAGRAM], &key, 2).is_err());
    }

    #[test]
    fn peer_test_and_hole_punch_round_trip_and_reject_tampering() {
        let key = [7u8; 32];
        let endpoint = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 1), 4567));
        let mut payload = blocks::datetime(1000);
        payload.extend_from_slice(&blocks::peer_test(5, 0, None, &[9; 80]).unwrap());
        payload.extend_from_slice(&blocks::padding(0).unwrap());
        let nonce = 0x11223344u32;
        let mut connection = [0u8; 8];
        connection[..4].copy_from_slice(&nonce.to_be_bytes());
        connection[4..].copy_from_slice(&nonce.to_be_bytes());
        let source = std::array::from_fn(|i| !connection[i]);
        let packet = encode_peer_test(&key, 2, connection, source, nonce, &payload).unwrap();
        let decoded = decode(&packet, &key, 2).unwrap();
        assert_eq!(decoded.kind, PEER_TEST);
        assert_eq!(decoded.destination_connection, connection);
        assert_eq!(decoded.source_connection, source);
        assert_eq!(decoded.datetime, Some(1000));
        let peer = decoded.peer_test.unwrap();
        assert_eq!(peer.message, 5);
        assert_eq!(peer.signed_data, vec![9; 80]);
        assert!(decode(&packet, &[8; 32], 2).is_err());
        assert!(decode(&packet, &key, 3).is_err());
        let mut bad = packet.clone();
        bad[40] ^= 1;
        assert!(decode(&bad, &key, 2).is_err());

        let mut payload = blocks::datetime(1001);
        payload.extend_from_slice(&blocks::address(endpoint));
        payload.extend_from_slice(
            &blocks::relay_response(0, nonce, 1001, Some(endpoint), &[4; 64], Some([5; 8]))
                .unwrap(),
        );
        payload.extend_from_slice(&blocks::padding(0).unwrap());
        let packet = encode_hole_punch(&key, 2, connection, source, [3; 8], 99, &payload).unwrap();
        let decoded = decode(&packet, &key, 2).unwrap();
        assert_eq!(decoded.kind, HOLE_PUNCH);
        assert_eq!(decoded.address, Some(endpoint));
        let response = decoded.relay_response.unwrap();
        assert_eq!(response.code, 0);
        assert_eq!(response.nonce, nonce);
        assert_eq!(response.token, Some([5; 8]));
    }
}
