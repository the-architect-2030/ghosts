//! Bounded peer-wire transfer state machine for BitTorrent-over-I2P: handshake
//! exchange, bitfield/choke/interested state, pipelined block requests, piece
//! assembly with SHA-1 verification, and upload-request events. The engine is
//! transport-agnostic and consumes/produces raw stream bytes.
use crate::torrent::{
    BlockRequest, Error, HANDSHAKE_LENGTH, MAX_PEER_PAYLOAD, PeerFramer, PeerHandshake,
    PeerMessage, REQUEST_BLOCK_SIZE, TorrentMeta, encode_peer_message, validate_block_request,
};
use crate::torrent_extensions::{
    EXTENSION_MSGID_I2P_DHT, EXTENSION_MSGID_I2P_PEX, EXTENSION_MSGID_UT_METADATA,
    EXTENSION_NAME_I2P_DHT, EXTENSION_NAME_I2P_PEX, ExtendedHandshake, I2pDhtPorts, MAX_PEX_PEERS,
    UtMetadataMessage, encode_i2p_dht, encode_i2p_pex, parse_i2p_dht, parse_i2p_pex,
};
use ghosts_i2p_crypto::symmetric::hash::sha1;
use std::collections::BTreeMap;

pub const MAX_IN_FLIGHT_REQUESTS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerEvent {
    HandshakeCompleted { peer_id: [u8; 20] },
    Choked,
    Unchoked,
    Interested,
    NotInterested,
    PieceVerified { index: u32, data: Vec<u8> },
    PieceRejected { index: u32 },
    BlockRequested(BlockRequest),
    RequestRejected(BlockRequest),
    ExtendedHandshake(ExtendedHandshake),
    UtMetadata(UtMetadataMessage),
    Pex(Vec<[u8; 32]>),
    DhtPorts(I2pDhtPorts),
    SuggestedPiece(u32),
    AllowedFast(u32),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerBatch {
    pub events: Vec<PeerEvent>,
    pub outgoing: Vec<Vec<u8>>,
}

struct PieceParts {
    data: Vec<u8>,
    blocks: Vec<bool>,
    received: usize,
}

pub struct PeerTransfer {
    meta: TorrentMeta,
    local_peer_id: [u8; 20],
    remote_peer_id: Option<[u8; 20]>,
    handshake_received: bool,
    handshake_buffer: Vec<u8>,
    initial_queued: bool,
    framer: PeerFramer,
    bitfield_len: usize,
    own_bitfield: Vec<u8>,
    remote_bitfield: Option<Vec<u8>>,
    remote_choked: bool,
    am_choking: bool,
    am_interested: bool,
    remote_interested: bool,
    in_flight: Vec<BlockRequest>,
    pieces: BTreeMap<u32, PieceParts>,
    dht_enabled: bool,
    metadata_size: Option<usize>,
    extended_handshake_sent: bool,
    remote_extensions: Option<ExtendedHandshake>,
    remote_supports_fast: bool,
    suggested_piece: Option<u32>,
    dht_ports: Option<I2pDhtPorts>,
    advertised_dht_ports: bool,
    known_pex_peers: Vec<[u8; 32]>,
    advertised_pex: bool,
}

fn bit_is_set(bitfield: &[u8], index: usize) -> bool {
    bitfield
        .get(index / 8)
        .is_some_and(|byte| byte & (0x80 >> (index % 8)) != 0)
}
fn set_bit(bitfield: &mut [u8], index: usize) {
    if let Some(byte) = bitfield.get_mut(index / 8) {
        *byte |= 0x80 >> (index % 8);
    }
}
fn valid_bitfield(bits: &[u8], length: usize, num_pieces: usize) -> bool {
    if bits.len() != length {
        return false;
    }
    let spare = num_pieces % 8;
    spare == 0
        || bits
            .last()
            .is_none_or(|byte| byte & ((1 << (8 - spare)) - 1) == 0)
}

impl PeerTransfer {
    pub fn new(
        meta: &TorrentMeta,
        local_peer_id: [u8; 20],
        own_bitfield: Vec<u8>,
    ) -> Result<Self, Error> {
        let bitfield_len = meta.pieces.len().div_ceil(8);
        if !valid_bitfield(&own_bitfield, bitfield_len, meta.pieces.len()) {
            return Err(Error::State);
        }
        let complete = (0..meta.pieces.len()).all(|index| bit_is_set(&own_bitfield, index));
        let metadata_size = (!meta.info_bytes.is_empty()).then_some(meta.info_bytes.len());
        Ok(Self {
            meta: meta.clone(),
            local_peer_id,
            remote_peer_id: None,
            handshake_received: false,
            handshake_buffer: Vec::with_capacity(HANDSHAKE_LENGTH),
            initial_queued: false,
            framer: PeerFramer::new(bitfield_len),
            bitfield_len,
            own_bitfield,
            remote_bitfield: None,
            remote_choked: true,
            am_choking: true,
            am_interested: !complete,
            remote_interested: false,
            in_flight: Vec::new(),
            pieces: BTreeMap::new(),
            dht_enabled: true,
            metadata_size,
            extended_handshake_sent: false,
            remote_extensions: None,
            remote_supports_fast: false,
            suggested_piece: None,
            dht_ports: None,
            advertised_dht_ports: false,
            known_pex_peers: Vec::new(),
            advertised_pex: false,
        })
    }

    pub fn info_hash(&self) -> [u8; 20] {
        self.meta.info_hash
    }
    pub fn set_dht_enabled(&mut self, enabled: bool) {
        self.dht_enabled = enabled;
    }
    pub fn set_dht_ports(&mut self, ports: Option<I2pDhtPorts>) {
        self.dht_ports = ports;
    }
    pub fn set_known_pex_peers(&mut self, peers: &[[u8; 32]]) {
        self.known_pex_peers = peers.iter().take(MAX_PEX_PEERS).copied().collect();
    }
    pub fn remote_extensions(&self) -> Option<&ExtendedHandshake> {
        self.remote_extensions.as_ref()
    }
    pub fn remote_supports_fast(&self) -> bool {
        self.remote_supports_fast
    }
    pub fn suggested_piece(&self) -> Option<u32> {
        self.suggested_piece
    }
    pub fn handshake_bytes(&self) -> [u8; HANDSHAKE_LENGTH] {
        let mut reserved = [0u8; 8];
        reserved[5] = 0x10; // BEP10 extended protocol
        reserved[7] = 0x04; // BEP6 fast extension
        PeerHandshake {
            info_hash: self.meta.info_hash,
            peer_id: self.local_peer_id,
            reserved,
        }
        .encode()
    }
    pub fn established(&self) -> bool {
        self.handshake_received
    }
    pub fn remote_peer_id(&self) -> Option<[u8; 20]> {
        self.remote_peer_id
    }
    pub fn own_has_piece(&self, index: usize) -> bool {
        index < self.meta.pieces.len() && bit_is_set(&self.own_bitfield, index)
    }
    pub fn remote_has_piece(&self, index: usize) -> bool {
        self.remote_bitfield
            .as_ref()
            .is_some_and(|bits| index < self.meta.pieces.len() && bit_is_set(bits, index))
    }
    pub fn remote_choked(&self) -> bool {
        self.remote_choked
    }
    pub fn am_choking(&self) -> bool {
        self.am_choking
    }
    pub fn am_interested(&self) -> bool {
        self.am_interested
    }
    pub fn remote_interested(&self) -> bool {
        self.remote_interested
    }
    pub fn pending_requests(&self) -> &[BlockRequest] {
        &self.in_flight
    }
    pub fn own_bitfield(&self) -> &[u8] {
        &self.own_bitfield
    }
    pub fn remote_bitfield(&self) -> Option<&[u8]> {
        self.remote_bitfield.as_deref()
    }

    /// Queue the local handshake, optional bitfield, and interested message
    /// once. Callers can use this for outbound peers or after accepting an
    /// inbound handshake.
    pub fn queue_initial(&mut self) -> Result<Vec<Vec<u8>>, Error> {
        if self.initial_queued {
            return Ok(Vec::new());
        }
        self.initial_queued = true;
        let mut out = vec![self.handshake_bytes().to_vec()];
        if self.bitfield_len > 0 {
            let any_owned = (0..self.meta.pieces.len()).any(|index| self.own_has_piece(index));
            let all_owned = (0..self.meta.pieces.len()).all(|index| self.own_has_piece(index));
            let message = if self.handshake_received && self.remote_supports_fast {
                if all_owned {
                    PeerMessage::HaveAll
                } else if !any_owned {
                    PeerMessage::HaveNone
                } else {
                    PeerMessage::Bitfield(self.own_bitfield.clone())
                }
            } else {
                PeerMessage::Bitfield(self.own_bitfield.clone())
            };
            out.push(encode_peer_message(&message)?);
        }
        if self.am_interested {
            out.push(encode_peer_message(&PeerMessage::Interested)?);
        }
        Ok(out)
    }

    fn fill_requests(&mut self, outgoing: &mut Vec<Vec<u8>>) -> Result<(), Error> {
        if !self.handshake_received || self.remote_choked || !self.am_interested {
            return Ok(());
        }
        while self.in_flight.len() < MAX_IN_FLIGHT_REQUESTS {
            let mut chosen = None;
            'search: for index in 0..self.meta.pieces.len() {
                if self.own_has_piece(index) || !self.remote_has_piece(index) {
                    continue;
                }
                let Some(piece_size) = self.meta.piece_size(index) else {
                    continue;
                };
                let block_count = piece_size.div_ceil(REQUEST_BLOCK_SIZE);
                for block_index in 0..block_count {
                    let begin = block_index * REQUEST_BLOCK_SIZE;
                    let length = (piece_size - begin).min(REQUEST_BLOCK_SIZE);
                    let request = BlockRequest {
                        index: index as u32,
                        begin: begin as u32,
                        length: length as u32,
                    };
                    let already_received = self.pieces.get(&(index as u32)).is_some_and(|parts| {
                        parts.blocks.get(block_index).copied().unwrap_or(false)
                    });
                    if already_received || self.in_flight.contains(&request) {
                        continue;
                    }
                    chosen = Some(request);
                    break 'search;
                }
            }
            let Some(request) = chosen else {
                break;
            };
            outgoing.push(encode_peer_message(&PeerMessage::Request(request.clone()))?);
            self.in_flight.push(request);
        }
        Ok(())
    }

    fn handle_message(&mut self, message: PeerMessage, batch: &mut PeerBatch) -> Result<(), Error> {
        match message {
            PeerMessage::KeepAlive
            | PeerMessage::Port(_)
            | PeerMessage::Cancel(_)
            | PeerMessage::Unknown { .. } => {}
            PeerMessage::Extended { id, payload } => {
                if id == 0 {
                    let handshake = ExtendedHandshake::parse(&payload)?;
                    self.remote_extensions = Some(handshake.clone());
                    batch.events.push(PeerEvent::ExtendedHandshake(handshake));
                    if !self.extended_handshake_sent {
                        let local = ExtendedHandshake::local(self.metadata_size, self.dht_enabled);
                        batch
                            .outgoing
                            .push(encode_peer_message(&PeerMessage::Extended {
                                id: 0,
                                payload: local.encode()?,
                            })?);
                        self.extended_handshake_sent = true;
                    }
                    if !self.advertised_dht_ports
                        && let Some(ports) = self.dht_ports
                        && let Some(remote_id) = self
                            .remote_extensions
                            .as_ref()
                            .and_then(|handshake| handshake.m.get(EXTENSION_NAME_I2P_DHT))
                            .and_then(|value| u8::try_from(*value).ok())
                            .filter(|id| *id != 0)
                    {
                        batch
                            .outgoing
                            .push(encode_peer_message(&PeerMessage::Extended {
                                id: remote_id,
                                payload: encode_i2p_dht(ports)?,
                            })?);
                        self.advertised_dht_ports = true;
                    }
                    if !self.advertised_pex
                        && !self.known_pex_peers.is_empty()
                        && let Some(remote_id) = self
                            .remote_extensions
                            .as_ref()
                            .and_then(|handshake| handshake.m.get(EXTENSION_NAME_I2P_PEX))
                            .and_then(|value| u8::try_from(*value).ok())
                            .filter(|id| *id != 0)
                    {
                        batch
                            .outgoing
                            .push(encode_peer_message(&PeerMessage::Extended {
                                id: remote_id,
                                payload: encode_i2p_pex(&self.known_pex_peers)?,
                            })?);
                        self.advertised_pex = true;
                    }
                } else {
                    match id {
                        EXTENSION_MSGID_UT_METADATA => {
                            let message = UtMetadataMessage::parse(&payload)?;
                            if let UtMetadataMessage::Request { piece } = &message
                                && !self.meta.info_bytes.is_empty()
                                && let Some(remote_id) = self
                                    .remote_extensions
                                    .as_ref()
                                    .and_then(|handshake| handshake.m.get("ut_metadata"))
                                    .and_then(|value| u8::try_from(*value).ok())
                            {
                                let reply =
                                    UtMetadataMessage::reply(&self.meta.info_bytes, *piece)?;
                                batch
                                    .outgoing
                                    .push(encode_peer_message(&PeerMessage::Extended {
                                        id: remote_id,
                                        payload: reply,
                                    })?);
                            }
                            batch.events.push(PeerEvent::UtMetadata(message));
                        }
                        EXTENSION_MSGID_I2P_PEX => {
                            batch.events.push(PeerEvent::Pex(parse_i2p_pex(&payload)?));
                        }
                        EXTENSION_MSGID_I2P_DHT => {
                            batch
                                .events
                                .push(PeerEvent::DhtPorts(parse_i2p_dht(&payload)?));
                        }
                        _ => {}
                    }
                }
            }
            PeerMessage::Choke => {
                self.remote_choked = true;
                self.in_flight.clear();
                batch.events.push(PeerEvent::Choked);
            }
            PeerMessage::Unchoke => {
                self.remote_choked = false;
                batch.events.push(PeerEvent::Unchoked);
                self.fill_requests(&mut batch.outgoing)?;
            }
            PeerMessage::Interested => {
                self.remote_interested = true;
                batch.events.push(PeerEvent::Interested);
                if self.am_choking {
                    self.am_choking = false;
                    batch
                        .outgoing
                        .push(encode_peer_message(&PeerMessage::Unchoke)?);
                }
            }
            PeerMessage::NotInterested => {
                self.remote_interested = false;
                batch.events.push(PeerEvent::NotInterested);
            }
            PeerMessage::Have(index) => {
                if (index as usize) < self.meta.pieces.len() {
                    let bits = self
                        .remote_bitfield
                        .get_or_insert_with(|| vec![0u8; self.bitfield_len]);
                    set_bit(bits, index as usize);
                    self.fill_requests(&mut batch.outgoing)?;
                }
            }
            PeerMessage::Bitfield(bits) => {
                if !valid_bitfield(&bits, self.bitfield_len, self.meta.pieces.len()) {
                    return Err(Error::Peer);
                }
                self.remote_bitfield = Some(bits);
                self.fill_requests(&mut batch.outgoing)?;
            }
            PeerMessage::HaveAll => {
                if self.bitfield_len == 0 {
                    return Err(Error::Peer);
                }
                let mut bits = vec![0xffu8; self.bitfield_len];
                let spare = self.meta.pieces.len() % 8;
                if spare != 0
                    && let Some(last) = bits.last_mut()
                {
                    *last &= 0xff << (8 - spare);
                }
                self.remote_bitfield = Some(bits);
                self.fill_requests(&mut batch.outgoing)?;
            }
            PeerMessage::HaveNone => {
                self.remote_bitfield = Some(vec![0u8; self.bitfield_len]);
            }
            PeerMessage::SuggestPiece(index) => {
                if (index as usize) < self.meta.pieces.len()
                    && self.remote_has_piece(index as usize)
                {
                    self.suggested_piece = Some(index);
                }
                batch.events.push(PeerEvent::SuggestedPiece(index));
            }
            PeerMessage::AllowedFast(index) => {
                batch.events.push(PeerEvent::AllowedFast(index));
            }
            PeerMessage::Request(block) => {
                validate_block_request(&self.meta, &block)?;
                batch.events.push(PeerEvent::BlockRequested(block));
            }
            PeerMessage::RejectRequest(block) => {
                self.in_flight.retain(|request| request != &block);
                batch.events.push(PeerEvent::RequestRejected(block));
                self.fill_requests(&mut batch.outgoing)?;
            }
            PeerMessage::Piece {
                index,
                begin,
                block,
            } => {
                let piece_index = index as usize;
                let Some(piece_size) = self.meta.piece_size(piece_index) else {
                    return Err(Error::Peer);
                };
                if !(begin as usize).is_multiple_of(REQUEST_BLOCK_SIZE) {
                    return Err(Error::Peer);
                }
                let begin_usize = begin as usize;
                if begin_usize >= piece_size {
                    return Err(Error::Peer);
                }
                let block_index = begin_usize / REQUEST_BLOCK_SIZE;
                let expected = (piece_size - begin_usize).min(REQUEST_BLOCK_SIZE);
                if block.len() != expected {
                    return Err(Error::Peer);
                }
                if self.own_has_piece(piece_index) {
                    return Ok(());
                }
                let request = BlockRequest {
                    index,
                    begin,
                    length: block.len() as u32,
                };
                if let Some(position) = self.in_flight.iter().position(|item| item == &request) {
                    self.in_flight.remove(position);
                }
                let parts = self.pieces.entry(index).or_insert_with(|| PieceParts {
                    data: vec![0u8; piece_size],
                    blocks: vec![false; piece_size.div_ceil(REQUEST_BLOCK_SIZE)],
                    received: 0,
                });
                if !parts.blocks[block_index] {
                    parts.data[begin_usize..begin_usize + block.len()].copy_from_slice(&block);
                    parts.blocks[block_index] = true;
                    parts.received += 1;
                }
                let complete = parts.received == parts.blocks.len();
                if complete {
                    let parts = self.pieces.remove(&index).expect("piece parts");
                    if sha1(&parts.data)[..] == self.meta.pieces[piece_index][..] {
                        set_bit(&mut self.own_bitfield, piece_index);
                        batch
                            .outgoing
                            .push(encode_peer_message(&PeerMessage::Have(index))?);
                        batch.events.push(PeerEvent::PieceVerified {
                            index,
                            data: parts.data,
                        });
                        let all_complete =
                            (0..self.meta.pieces.len()).all(|item| self.own_has_piece(item));
                        if all_complete {
                            self.am_interested = false;
                            self.in_flight.clear();
                            batch
                                .outgoing
                                .push(encode_peer_message(&PeerMessage::NotInterested)?);
                        } else {
                            self.fill_requests(&mut batch.outgoing)?;
                        }
                    } else {
                        self.in_flight.retain(|item| item.index != index);
                        batch.events.push(PeerEvent::PieceRejected { index });
                        self.fill_requests(&mut batch.outgoing)?;
                    }
                } else {
                    self.fill_requests(&mut batch.outgoing)?;
                }
            }
        }
        Ok(())
    }

    /// Consume raw stream bytes, completing the peer handshake first if needed,
    /// and return decoded events plus encoded messages to send back.
    pub fn receive(&mut self, input: &[u8]) -> Result<PeerBatch, Error> {
        let mut batch = PeerBatch::default();
        if !self.handshake_received {
            let needed = HANDSHAKE_LENGTH.saturating_sub(self.handshake_buffer.len());
            let take = needed.min(input.len());
            self.handshake_buffer.extend_from_slice(&input[..take]);
            if self.handshake_buffer.len() < HANDSHAKE_LENGTH {
                return Ok(batch);
            }
            let handshake = PeerHandshake::decode(&self.handshake_buffer)?;
            if handshake.info_hash != self.meta.info_hash {
                return Err(Error::Peer);
            }
            self.remote_peer_id = Some(handshake.peer_id);
            self.handshake_received = true;
            self.remote_supports_fast = handshake.reserved[7] & 0x04 != 0;
            self.handshake_buffer.clear();
            if handshake.reserved[5] & 0x10 != 0 && !self.extended_handshake_sent {
                let local = ExtendedHandshake::local(self.metadata_size, self.dht_enabled);
                batch
                    .outgoing
                    .push(encode_peer_message(&PeerMessage::Extended {
                        id: 0,
                        payload: local.encode()?,
                    })?);
                self.extended_handshake_sent = true;
            }
            batch.events.push(PeerEvent::HandshakeCompleted {
                peer_id: handshake.peer_id,
            });
            let remainder = &input[take..];
            if remainder.len() > MAX_PEER_PAYLOAD * 2 {
                return Err(Error::Limit);
            }
            for message in self.framer.feed(remainder)? {
                self.handle_message(message, &mut batch)?;
            }
            return Ok(batch);
        }
        if input.len() > MAX_PEER_PAYLOAD * 2 {
            return Err(Error::Limit);
        }
        for message in self.framer.feed(input)? {
            self.handle_message(message, &mut batch)?;
        }
        Ok(batch)
    }
}
