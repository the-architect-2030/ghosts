//! Bounded BEP9/BEP10 magnet metadata-only peer session: exchanges extended
//! handshakes, requests ut_metadata pieces from a remote peer, reassembles and
//! verifies the `info` dictionary against the magnet info-hash, and returns a
//! parsed `TorrentMeta`.
use crate::torrent::{
    Error, HANDSHAKE_LENGTH, MAX_BENCODE_BYTES, MAX_NUM_PIECES, MAX_PEER_PAYLOAD, MetadataTransfer,
    PeerHandshake, PeerMessage, TorrentMeta, decode_peer_message, encode_peer_message,
};
use crate::torrent_extensions::{
    EXTENSION_MSGID_UT_METADATA, EXTENSION_NAME_UT_METADATA, ExtendedHandshake, UtMetadataMessage,
};

pub const MAX_METADATA_PIECES: usize = MAX_NUM_PIECES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataPeerEvent {
    HandshakeCompleted {
        peer_id: [u8; 20],
    },
    ExtendedHandshake(ExtendedHandshake),
    MetadataStarted {
        total_size: usize,
    },
    MetadataProgress {
        received_pieces: usize,
        total_pieces: usize,
    },
    MetadataComplete {
        meta: TorrentMeta,
    },
    MetadataRejected {
        piece: usize,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetadataPeerBatch {
    pub events: Vec<MetadataPeerEvent>,
    pub outgoing: Vec<Vec<u8>>,
}

pub struct MetadataPeer {
    info_hash: [u8; 20],
    local_peer_id: [u8; 20],
    dht_enabled: bool,
    handshake_received: bool,
    handshake_buffer: Vec<u8>,
    initial_queued: bool,
    extended_handshake_sent: bool,
    frame_buffer: Vec<u8>,
    remote_ut_metadata_id: Option<u8>,
    transfer: Option<MetadataTransfer>,
    completed: bool,
}

impl MetadataPeer {
    pub fn new(info_hash: [u8; 20], local_peer_id: [u8; 20]) -> Self {
        Self {
            info_hash,
            local_peer_id,
            dht_enabled: true,
            handshake_received: false,
            handshake_buffer: Vec::with_capacity(HANDSHAKE_LENGTH),
            initial_queued: false,
            extended_handshake_sent: false,
            frame_buffer: Vec::new(),
            remote_ut_metadata_id: None,
            transfer: None,
            completed: false,
        }
    }
    pub fn set_dht_enabled(&mut self, enabled: bool) {
        self.dht_enabled = enabled;
    }
    pub fn info_hash(&self) -> [u8; 20] {
        self.info_hash
    }
    pub fn handshake_bytes(&self) -> [u8; HANDSHAKE_LENGTH] {
        let mut reserved = [0u8; 8];
        reserved[5] = 0x10; // BEP10 extended protocol required for magnet metadata
        PeerHandshake {
            info_hash: self.info_hash,
            peer_id: self.local_peer_id,
            reserved,
        }
        .encode()
    }
    pub fn established(&self) -> bool {
        self.handshake_received
    }
    pub fn completed(&self) -> bool {
        self.completed
    }
    pub fn metadata_size(&self) -> Option<usize> {
        self.transfer.as_ref().map(MetadataTransfer::total_size)
    }
    pub fn queue_initial(&mut self) -> Result<Vec<Vec<u8>>, Error> {
        if self.initial_queued {
            return Ok(Vec::new());
        }
        self.initial_queued = true;
        Ok(vec![self.handshake_bytes().to_vec()])
    }

    fn request_next_piece(&mut self, outgoing: &mut Vec<Vec<u8>>) -> Result<(), Error> {
        let Some(remote_id) = self.remote_ut_metadata_id else {
            return Ok(());
        };
        let Some(piece) = self
            .transfer
            .as_ref()
            .and_then(MetadataTransfer::next_piece)
        else {
            return Ok(());
        };
        let payload = UtMetadataMessage::Request { piece }.encode()?;
        outgoing.push(encode_peer_message(&PeerMessage::Extended {
            id: remote_id,
            payload,
        })?);
        Ok(())
    }

    fn handle_extended(
        &mut self,
        id: u8,
        payload: &[u8],
        batch: &mut MetadataPeerBatch,
    ) -> Result<(), Error> {
        if id == 0 {
            let handshake = ExtendedHandshake::parse(payload)?;
            let remote_id = handshake
                .m
                .get(EXTENSION_NAME_UT_METADATA)
                .and_then(|value| match u8::try_from(*value) {
                    Ok(value) if value != 0 => Some(value),
                    _ => None,
                });
            self.remote_ut_metadata_id = remote_id;
            let mut started = false;
            if let Some(total_size) = handshake.metadata_size
                && self.transfer.is_none()
                && remote_id.is_some()
                && total_size > 0
                && total_size <= MAX_BENCODE_BYTES
            {
                let transfer = MetadataTransfer::new(self.info_hash, total_size)?;
                batch
                    .events
                    .push(MetadataPeerEvent::MetadataStarted { total_size });
                self.transfer = Some(transfer);
                started = true;
            }
            batch
                .events
                .push(MetadataPeerEvent::ExtendedHandshake(handshake));
            if started {
                self.request_next_piece(&mut batch.outgoing)?;
            }
            return Ok(());
        }
        if id != EXTENSION_MSGID_UT_METADATA {
            return Ok(());
        }
        let message = UtMetadataMessage::parse(payload)?;
        match message {
            UtMetadataMessage::Data {
                piece,
                total_size,
                data,
            } => {
                let Some(transfer) = self.transfer.as_mut() else {
                    return Err(Error::State);
                };
                if transfer.total_size() != total_size {
                    return Err(Error::Peer);
                }
                if transfer.apply_piece(piece, &data)? {
                    batch.events.push(MetadataPeerEvent::MetadataProgress {
                        received_pieces: transfer.received_piece_count(),
                        total_pieces: transfer.piece_count(),
                    });
                }
                if transfer.complete() {
                    let meta = transfer.parse_metainfo()?;
                    self.completed = true;
                    batch
                        .events
                        .push(MetadataPeerEvent::MetadataComplete { meta });
                } else {
                    self.request_next_piece(&mut batch.outgoing)?;
                }
            }
            UtMetadataMessage::Reject { piece } => {
                batch
                    .events
                    .push(MetadataPeerEvent::MetadataRejected { piece });
            }
            UtMetadataMessage::Request { .. } => {}
        }
        Ok(())
    }

    fn handle_message(
        &mut self,
        message: PeerMessage,
        batch: &mut MetadataPeerBatch,
    ) -> Result<(), Error> {
        match message {
            PeerMessage::Extended { id, payload } => {
                self.handle_extended(id, &payload, batch)?;
            }
            PeerMessage::KeepAlive
            | PeerMessage::Choke
            | PeerMessage::Unchoke
            | PeerMessage::Interested
            | PeerMessage::NotInterested
            | PeerMessage::Have(_)
            | PeerMessage::Bitfield(_)
            | PeerMessage::Request(_)
            | PeerMessage::Piece { .. }
            | PeerMessage::Cancel(_)
            | PeerMessage::HaveAll
            | PeerMessage::HaveNone
            | PeerMessage::SuggestPiece(_)
            | PeerMessage::RejectRequest(_)
            | PeerMessage::AllowedFast(_)
            | PeerMessage::Port(_)
            | PeerMessage::Unknown { .. } => {}
        }
        Ok(())
    }

    fn process_frames(&mut self, batch: &mut MetadataPeerBatch) -> Result<(), Error> {
        loop {
            if self.frame_buffer.len() < 4 {
                break;
            }
            let length =
                u32::from_be_bytes(self.frame_buffer[..4].try_into().expect("4 bytes")) as usize;
            if length > MAX_PEER_PAYLOAD {
                return Err(Error::Limit);
            }
            if self.frame_buffer.len() < 4 + length {
                break;
            }
            let payload: Vec<u8> = self.frame_buffer[4..4 + length].to_vec();
            self.frame_buffer.drain(..4 + length);
            let message = if payload.first() == Some(&5) {
                // Piece count is unknown before metadata arrives; accept any
                // bounded Bitfield payload for metadata-only sessions.
                PeerMessage::Bitfield(payload[1..].to_vec())
            } else {
                decode_peer_message(&payload, 0)?
            };
            self.handle_message(message, batch)?;
        }
        Ok(())
    }

    pub fn receive(&mut self, input: &[u8]) -> Result<MetadataPeerBatch, Error> {
        let mut batch = MetadataPeerBatch::default();
        if !self.handshake_received {
            let needed = HANDSHAKE_LENGTH.saturating_sub(self.handshake_buffer.len());
            let take = needed.min(input.len());
            self.handshake_buffer.extend_from_slice(&input[..take]);
            if self.handshake_buffer.len() < HANDSHAKE_LENGTH {
                return Ok(batch);
            }
            let handshake = PeerHandshake::decode(&self.handshake_buffer)?;
            if handshake.info_hash != self.info_hash {
                return Err(Error::Peer);
            }
            if handshake.reserved[5] & 0x10 == 0 {
                return Err(Error::Peer);
            }
            self.handshake_received = true;
            self.handshake_buffer.clear();
            batch.events.push(MetadataPeerEvent::HandshakeCompleted {
                peer_id: handshake.peer_id,
            });
            if !self.extended_handshake_sent {
                let local = ExtendedHandshake::local(None, self.dht_enabled);
                batch
                    .outgoing
                    .push(encode_peer_message(&PeerMessage::Extended {
                        id: 0,
                        payload: local.encode()?,
                    })?);
                self.extended_handshake_sent = true;
            }
            let remainder = &input[take..];
            if remainder.len() > MAX_PEER_PAYLOAD * 2 {
                return Err(Error::Limit);
            }
            self.frame_buffer.extend_from_slice(remainder);
            self.process_frames(&mut batch)?;
            return Ok(batch);
        }
        if input.len() > MAX_PEER_PAYLOAD * 2 {
            return Err(Error::Limit);
        }
        self.frame_buffer.extend_from_slice(input);
        self.process_frames(&mut batch)?;
        Ok(batch)
    }
}
