//! Bounded offline local torrent DHT state: Kademlia routing table with i2pd's
//! node-ID/port derivation, 54-byte node-info persistence, DHT torrent peer
//! stores and KRPC ping/find_node/get_peers/announce_peer bencode codecs.
use crate::torrent::{Bencode, Error, MAX_BENCODE_BYTES, bencode_encode, bencode_parse};
use std::collections::BTreeMap;
use std::path::Path;

pub const NODE_ID_LEN: usize = 20;
pub const MAX_NODE_INFO_LEN: usize = 54;
pub const MAX_BUCKET_CAPACITY: usize = 8;
pub const MAX_ROUTING_NODES: usize = 512;
pub const MAX_STORED_TORRENT_PEERS: usize = 512;
pub const MAX_DHT_NODES_IN_PACKET: usize = 64;
pub const MAX_KRPC_TRANSACTION_LEN: usize = 16;
pub const MAX_KRPC_ERROR_TEXT: usize = 256;

pub type NodeId = [u8; NODE_ID_LEN];

pub fn derive_node_id(peer: &[u8; 32], port: u16, random_tail: [u8; 14]) -> NodeId {
    let mut id = [0u8; NODE_ID_LEN];
    id[..4].copy_from_slice(&peer[..4]);
    id[4] = peer[4] ^ ((port >> 8) as u8);
    id[5] = peer[5] ^ ((port & 0xff) as u8);
    id[6..].copy_from_slice(&random_tail);
    id
}

pub fn verify_node_id(id: &NodeId, peer: &[u8; 32], port: u16) -> bool {
    port != 0
        && id[..4] == peer[..4]
        && (u16::from(id[4]) ^ u16::from(peer[4])) == (port >> 8)
        && (u16::from(id[5]) ^ u16::from(peer[5])) == (port & 0xff)
}

pub fn xor_distance(left: &NodeId, right: &NodeId) -> NodeId {
    let mut out = [0u8; NODE_ID_LEN];
    for index in 0..NODE_ID_LEN {
        out[index] = left[index] ^ right[index];
    }
    out
}

fn lowest_bit(id: &NodeId) -> i16 {
    for index in (0..NODE_ID_LEN).rev() {
        let byte = id[index];
        if byte != 0 {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    return (index * 8 + bit) as i16;
                }
            }
        }
    }
    -1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DhtNodeInfo {
    pub id: NodeId,
    pub peer: [u8; 32],
    pub port: u16,
}
impl DhtNodeInfo {
    pub fn encode(&self) -> [u8; MAX_NODE_INFO_LEN] {
        let mut out = [0u8; MAX_NODE_INFO_LEN];
        out[..20].copy_from_slice(&self.id);
        out[20..52].copy_from_slice(&self.peer);
        out[52..54].copy_from_slice(&self.port.to_be_bytes());
        out
    }
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        if input.len() != MAX_NODE_INFO_LEN {
            return Err(Error::Limit);
        }
        let id: NodeId = input[..20].try_into().expect("20 bytes");
        let peer: [u8; 32] = input[20..52].try_into().expect("32 bytes");
        let port = u16::from_be_bytes([input[52], input[53]]);
        if !verify_node_id(&id, &peer, port) {
            return Err(Error::Peer);
        }
        Ok(Self { id, peer, port })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhtNode {
    pub info: DhtNodeInfo,
    pub last_seen: u64,
}
impl DhtNode {
    pub fn new(info: DhtNodeInfo, last_seen: u64) -> Result<Self, Error> {
        if !verify_node_id(&info.id, &info.peer, info.port) {
            return Err(Error::Peer);
        }
        Ok(Self { info, last_seen })
    }
}

#[derive(Debug, Clone)]
struct Bucket {
    start: NodeId,
    nodes: BTreeMap<NodeId, DhtNode>,
    last_update: u64,
}
impl Bucket {
    fn new(start: NodeId, now: u64) -> Self {
        Self {
            start,
            nodes: BTreeMap::new(),
            last_update: now,
        }
    }
    fn contains(&self, next_start: Option<NodeId>, id: &NodeId) -> bool {
        id >= &self.start && next_start.is_none_or(|next| id < &next)
    }
}

#[derive(Debug, Clone)]
pub struct RoutingTable {
    our_node: NodeId,
    buckets: Vec<Bucket>,
}
impl RoutingTable {
    pub fn new(our_node: NodeId, now: u64) -> Self {
        Self {
            our_node,
            buckets: vec![Bucket::new([0u8; NODE_ID_LEN], now)],
        }
    }
    pub fn our_node(&self) -> NodeId {
        self.our_node
    }
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }
    pub fn node_count(&self) -> usize {
        self.buckets.iter().map(|bucket| bucket.nodes.len()).sum()
    }
    pub fn nodes(&self) -> Vec<DhtNode> {
        self.buckets
            .iter()
            .flat_map(|bucket| bucket.nodes.values().cloned())
            .collect()
    }
    fn bucket_index(&self, id: &NodeId) -> usize {
        self.buckets
            .iter()
            .rposition(|bucket| &bucket.start <= id)
            .unwrap_or(0)
    }
    pub fn find_bucket_nodes(&self, id: &NodeId, max: usize) -> Vec<DhtNodeInfo> {
        let index = self.bucket_index(id);
        let mut nodes: Vec<DhtNodeInfo> = self.buckets[index]
            .nodes
            .values()
            .map(|node| node.info)
            .collect();
        if nodes.is_empty()
            && let Some(next) = self.buckets.get(index + 1)
        {
            nodes = next.nodes.values().map(|node| node.info).collect();
        }
        nodes.sort_by_key(|info| xor_distance(&info.id, id));
        nodes.truncate(max.min(MAX_DHT_NODES_IN_PACKET));
        nodes
    }
    fn split_bucket(&mut self, index: usize, now: u64) -> bool {
        let next_start = self.buckets.get(index + 1).map(|bucket| bucket.start);
        let next_bit = next_start.as_ref().map(lowest_bit).unwrap_or(-1);
        let bit = lowest_bit(&self.buckets[index].start).max(next_bit) + 1;
        if bit >= (NODE_ID_LEN * 8) as i16 {
            return false;
        }
        let mut middle = self.buckets[index].start;
        middle[(bit / 8) as usize] |= 0x80 >> (bit % 8);
        let mut new_bucket = Bucket::new(middle, now);
        let old_start = self.buckets[index].start;
        let next_after = self.buckets.get(index + 1).map(|bucket| bucket.start);
        let moved: Vec<(NodeId, DhtNode)> = self.buckets[index]
            .nodes
            .iter()
            .filter(|(id, _)| **id >= middle)
            .map(|(id, node)| (*id, node.clone()))
            .collect();
        for (id, node) in moved {
            self.buckets[index].nodes.remove(&id);
            new_bucket.nodes.insert(id, node);
        }
        if self.buckets[index].nodes.is_empty() && next_after.is_none() {
            // Keep the root boundary unless a new lower bucket exists; the split
            // always creates a higher half, so retaining the lower bucket is fine.
            let _ = old_start;
        }
        self.buckets.insert(index + 1, new_bucket);
        true
    }
    fn add_node(&mut self, node: DhtNode, now: u64) -> bool {
        let id = node.info.id;
        if id == self.our_node {
            return false;
        }
        let mut index = self.bucket_index(&id);
        let existing = self.buckets[index].nodes.contains_key(&id);
        if existing {
            self.buckets[index].nodes.insert(id, node);
            self.buckets[index].last_update = now;
            return true;
        }
        while self.buckets[index].nodes.len() >= MAX_BUCKET_CAPACITY {
            let next_start = self.buckets.get(index + 1).map(|bucket| bucket.start);
            if !self.buckets[index].contains(next_start, &self.our_node) {
                return false;
            }
            if !self.split_bucket(index, now) {
                return false;
            }
            index = self.bucket_index(&id);
        }
        self.buckets[index].nodes.insert(id, node);
        self.buckets[index].last_update = now;
        true
    }
    pub fn add(&mut self, info: DhtNodeInfo, now: u64) -> bool {
        let Ok(node) = DhtNode::new(info, now) else {
            return false;
        };
        self.add_node(node, now)
    }
    pub fn remove(&mut self, id: &NodeId) -> bool {
        let index = self.bucket_index(id);
        self.buckets[index].nodes.remove(id).is_some()
    }
    pub fn get(&self, id: &NodeId) -> Option<&DhtNode> {
        let index = self.bucket_index(id);
        self.buckets[index].nodes.get(id)
    }
    pub fn delete_expired(&mut self, now: u64, node_expiration: u64) -> usize {
        let mut removed = 0;
        for bucket in &mut self.buckets {
            let before = bucket.nodes.len();
            bucket
                .nodes
                .retain(|_, node| now <= node.last_seen.saturating_add(node_expiration));
            removed += before - bucket.nodes.len();
        }
        removed
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DhtTorrentPeers {
    peers: BTreeMap<[u8; 32], u64>,
}
impl DhtTorrentPeers {
    pub fn add(&mut self, peer: [u8; 32], now: u64) -> bool {
        if self.peers.contains_key(&peer) || self.peers.len() >= MAX_STORED_TORRENT_PEERS {
            if let Some(seen) = self.peers.get_mut(&peer) {
                *seen = now;
            }
            return false;
        }
        self.peers.insert(peer, now);
        true
    }
    pub fn has_peers(&self) -> bool {
        !self.peers.is_empty()
    }
    pub fn peers(&self, now: u64, peer_expiration: u64) -> Vec<[u8; 32]> {
        self.peers
            .iter()
            .filter_map(|(peer, seen)| {
                (now <= seen.saturating_add(peer_expiration)).then_some(*peer)
            })
            .collect()
    }
    pub fn cleanup(&mut self, now: u64, peer_expiration: u64) -> bool {
        self.peers
            .retain(|_, seen| now <= seen.saturating_add(peer_expiration));
        self.peers.is_empty()
    }
    pub fn encode_bencoded(&self) -> Result<Vec<u8>, Error> {
        if self.peers.len() > MAX_STORED_TORRENT_PEERS {
            return Err(Error::Limit);
        }
        let list = self
            .peers
            .keys()
            .map(|peer| Bencode::Bytes(peer.to_vec()))
            .collect();
        bencode_encode(&Bencode::List(list))
    }
    pub fn parse_bencoded(input: &[u8]) -> Result<Self, Error> {
        if input.is_empty() || input.len() > MAX_BENCODE_BYTES {
            return Err(Error::Limit);
        }
        let Bencode::List(items) = bencode_parse(input)? else {
            return Err(Error::Peer);
        };
        if items.len() > MAX_STORED_TORRENT_PEERS {
            return Err(Error::Limit);
        }
        let mut peers = Self::default();
        for item in items {
            let Bencode::Bytes(bytes) = item else {
                return Err(Error::Peer);
            };
            if bytes.len() != 32 {
                return Err(Error::Peer);
            }
            let peer: [u8; 32] = bytes.as_slice().try_into().expect("32 bytes");
            peers.peers.insert(peer, 0);
        }
        Ok(peers)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KrpcQuery {
    Ping {
        id: NodeId,
    },
    FindNode {
        id: NodeId,
        target: NodeId,
    },
    GetPeers {
        id: NodeId,
        info_hash: [u8; 20],
    },
    AnnouncePeer {
        id: NodeId,
        info_hash: [u8; 20],
        token: [u8; 8],
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KrpcResponse {
    pub id: NodeId,
    pub token: Option<[u8; 8]>,
    pub values: Vec<[u8; 32]>,
    pub nodes: Vec<DhtNodeInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KrpcMessage {
    Query {
        transaction: Vec<u8>,
        query: KrpcQuery,
    },
    Response {
        transaction: Vec<u8>,
        response: KrpcResponse,
    },
    Error {
        transaction: Vec<u8>,
        code: i64,
        message: String,
    },
}

fn dict_get<'a>(map: &'a BTreeMap<Vec<u8>, Bencode>, key: &[u8]) -> Option<&'a Bencode> {
    map.get(key)
}
fn bytes(value: &Bencode) -> Option<&[u8]> {
    match value {
        Bencode::Bytes(bytes) => Some(bytes),
        _ => None,
    }
}
fn int(value: &Bencode) -> Option<i64> {
    match value {
        Bencode::Int(value) => Some(*value),
        _ => None,
    }
}
fn fixed<const N: usize>(value: Option<&Bencode>) -> Result<[u8; N], Error> {
    let bytes = value.and_then(bytes).ok_or(Error::Peer)?;
    if bytes.len() != N {
        return Err(Error::Peer);
    }
    Ok(bytes.try_into().expect("fixed bytes"))
}
fn parse_transaction(root: &BTreeMap<Vec<u8>, Bencode>) -> Result<Vec<u8>, Error> {
    let tx = dict_get(root, b"t").and_then(bytes).ok_or(Error::Peer)?;
    if tx.is_empty() || tx.len() > MAX_KRPC_TRANSACTION_LEN {
        return Err(Error::Peer);
    }
    Ok(tx.to_vec())
}
fn parse_id_map(map: &BTreeMap<Vec<u8>, Bencode>) -> Result<NodeId, Error> {
    fixed::<20>(dict_get(map, b"id"))
}

fn parse_node_bytes(value: &Bencode) -> Result<Vec<DhtNodeInfo>, Error> {
    let raw = bytes(value).ok_or(Error::Peer)?;
    if !raw.len().is_multiple_of(MAX_NODE_INFO_LEN) {
        return Err(Error::Peer);
    }
    if raw.len() / MAX_NODE_INFO_LEN > MAX_DHT_NODES_IN_PACKET {
        return Err(Error::Limit);
    }
    let mut nodes = Vec::new();
    for chunk in raw.as_chunks::<MAX_NODE_INFO_LEN>().0 {
        nodes.push(DhtNodeInfo::decode(chunk)?);
    }
    Ok(nodes)
}

impl KrpcMessage {
    fn transaction(&self) -> &[u8] {
        match self {
            Self::Query { transaction, .. }
            | Self::Response { transaction, .. }
            | Self::Error { transaction, .. } => transaction,
        }
    }
    fn validate_transaction(transaction: &[u8]) -> Result<(), Error> {
        if transaction.is_empty() || transaction.len() > MAX_KRPC_TRANSACTION_LEN {
            Err(Error::Peer)
        } else {
            Ok(())
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        Self::validate_transaction(self.transaction())?;
        let mut root = BTreeMap::new();
        match self {
            Self::Query { transaction, query } => {
                let mut a = BTreeMap::new();
                let name: &[u8] = match query {
                    KrpcQuery::Ping { id } => {
                        a.insert(b"id".to_vec(), Bencode::Bytes(id.to_vec()));
                        b"ping"
                    }
                    KrpcQuery::FindNode { id, target } => {
                        a.insert(b"id".to_vec(), Bencode::Bytes(id.to_vec()));
                        a.insert(b"target".to_vec(), Bencode::Bytes(target.to_vec()));
                        b"find_node"
                    }
                    KrpcQuery::GetPeers { id, info_hash } => {
                        a.insert(b"id".to_vec(), Bencode::Bytes(id.to_vec()));
                        a.insert(b"info_hash".to_vec(), Bencode::Bytes(info_hash.to_vec()));
                        b"get_peers"
                    }
                    KrpcQuery::AnnouncePeer {
                        id,
                        info_hash,
                        token,
                    } => {
                        a.insert(b"id".to_vec(), Bencode::Bytes(id.to_vec()));
                        a.insert(b"info_hash".to_vec(), Bencode::Bytes(info_hash.to_vec()));
                        a.insert(b"token".to_vec(), Bencode::Bytes(token.to_vec()));
                        b"announce_peer"
                    }
                };
                root.insert(b"a".to_vec(), Bencode::Dict(a));
                root.insert(b"q".to_vec(), Bencode::Bytes(name.to_vec()));
                root.insert(b"t".to_vec(), Bencode::Bytes(transaction.clone()));
                root.insert(b"y".to_vec(), Bencode::Bytes(b"q".to_vec()));
            }
            Self::Response {
                transaction,
                response,
            } => {
                let mut r = BTreeMap::new();
                r.insert(b"id".to_vec(), Bencode::Bytes(response.id.to_vec()));
                if let Some(token) = &response.token {
                    r.insert(b"token".to_vec(), Bencode::Bytes(token.to_vec()));
                }
                if !response.values.is_empty() {
                    let values = response
                        .values
                        .iter()
                        .map(|peer| Bencode::Bytes(peer.to_vec()))
                        .collect();
                    r.insert(b"values".to_vec(), Bencode::List(values));
                } else if !response.nodes.is_empty() {
                    let mut nodes = Vec::with_capacity(response.nodes.len() * MAX_NODE_INFO_LEN);
                    for node in &response.nodes {
                        nodes.extend_from_slice(&node.encode());
                    }
                    r.insert(b"nodes".to_vec(), Bencode::Bytes(nodes));
                }
                root.insert(b"r".to_vec(), Bencode::Dict(r));
                root.insert(b"t".to_vec(), Bencode::Bytes(transaction.clone()));
                root.insert(b"y".to_vec(), Bencode::Bytes(b"r".to_vec()));
            }
            Self::Error {
                transaction,
                code,
                message,
            } => {
                if message.len() > MAX_KRPC_ERROR_TEXT {
                    return Err(Error::Limit);
                }
                root.insert(
                    b"e".to_vec(),
                    Bencode::List(vec![
                        Bencode::Int(*code),
                        Bencode::Bytes(message.as_bytes().to_vec()),
                    ]),
                );
                root.insert(b"t".to_vec(), Bencode::Bytes(transaction.clone()));
                root.insert(b"y".to_vec(), Bencode::Bytes(b"e".to_vec()));
            }
        }
        bencode_encode(&Bencode::Dict(root))
    }

    pub fn parse(input: &[u8]) -> Result<Self, Error> {
        if input.is_empty() || input.len() > MAX_BENCODE_BYTES {
            return Err(Error::Limit);
        }
        let Bencode::Dict(root) = bencode_parse(input)? else {
            return Err(Error::Peer);
        };
        let transaction = parse_transaction(&root)?;
        let kind = fixed::<1>(dict_get(&root, b"y")).map_err(|_| Error::Peer)?[0];
        match kind {
            b'q' => {
                let query_name =
                    bytes(dict_get(&root, b"q").ok_or(Error::Peer)?).ok_or(Error::Peer)?;
                let Bencode::Dict(a) = dict_get(&root, b"a").ok_or(Error::Peer)? else {
                    return Err(Error::Peer);
                };
                let id = parse_id_map(a)?;
                let query = match query_name {
                    b"ping" => KrpcQuery::Ping { id },
                    b"find_node" => KrpcQuery::FindNode {
                        id,
                        target: fixed::<20>(dict_get(a, b"target"))?,
                    },
                    b"get_peers" => KrpcQuery::GetPeers {
                        id,
                        info_hash: fixed::<20>(dict_get(a, b"info_hash"))?,
                    },
                    b"announce_peer" => KrpcQuery::AnnouncePeer {
                        id,
                        info_hash: fixed::<20>(dict_get(a, b"info_hash"))?,
                        token: fixed::<8>(dict_get(a, b"token"))?,
                    },
                    _ => return Err(Error::Peer),
                };
                Ok(Self::Query { transaction, query })
            }
            b'r' => {
                let Bencode::Dict(r) = dict_get(&root, b"r").ok_or(Error::Peer)? else {
                    return Err(Error::Peer);
                };
                let id = parse_id_map(r)?;
                let token = match dict_get(r, b"token") {
                    Some(value) => {
                        let raw = bytes(value).ok_or(Error::Peer)?;
                        if raw.len() < 8 {
                            return Err(Error::Peer);
                        }
                        Some(raw[..8].try_into().expect("8 bytes"))
                    }
                    None => None,
                };
                let values = match dict_get(r, b"values") {
                    Some(Bencode::List(items)) => {
                        if items.len() > MAX_DHT_NODES_IN_PACKET {
                            return Err(Error::Limit);
                        }
                        let mut peers = Vec::new();
                        for item in items {
                            let raw = bytes(item).ok_or(Error::Peer)?;
                            if raw.len() == 32 {
                                peers.push(raw.try_into().expect("32 bytes"));
                            }
                        }
                        peers
                    }
                    Some(_) => return Err(Error::Peer),
                    None => Vec::new(),
                };
                let nodes = match dict_get(r, b"nodes") {
                    Some(value) => parse_node_bytes(value)?,
                    None => Vec::new(),
                };
                if !values.is_empty() && !nodes.is_empty() {
                    return Err(Error::Peer);
                }
                Ok(Self::Response {
                    transaction,
                    response: KrpcResponse {
                        id,
                        token,
                        values,
                        nodes,
                    },
                })
            }
            b'e' => {
                let Some(Bencode::List(items)) = dict_get(&root, b"e") else {
                    return Err(Error::Peer);
                };
                if items.len() < 2 {
                    return Err(Error::Peer);
                }
                let code = int(items.first().ok_or(Error::Peer)?).ok_or(Error::Peer)?;
                let raw = bytes(items.get(1).ok_or(Error::Peer)?).ok_or(Error::Peer)?;
                if raw.len() > MAX_KRPC_ERROR_TEXT {
                    return Err(Error::Limit);
                }
                let message = std::str::from_utf8(raw).map_err(|_| Error::Peer)?;
                Ok(Self::Error {
                    transaction,
                    code,
                    message: message.to_owned(),
                })
            }
            _ => Err(Error::Peer),
        }
    }
}

impl KrpcQuery {
    pub fn node_id(&self) -> &NodeId {
        match self {
            Self::Ping { id }
            | Self::FindNode { id, .. }
            | Self::GetPeers { id, .. }
            | Self::AnnouncePeer { id, .. } => id,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DhtStore {
    pub node_id: NodeId,
    pub port: u16,
    pub table: RoutingTable,
}

/// Save the local node record first followed by routing-table node records
/// (each 54 bytes) with bounded output.
pub fn save_dht_store(path: &Path, our_peer: &[u8; 32], store: &DhtStore) -> Result<usize, Error> {
    let nodes = store.table.nodes();
    if nodes.len() > MAX_ROUTING_NODES {
        return Err(Error::Limit);
    }
    let mut out = Vec::with_capacity((nodes.len() + 1) * MAX_NODE_INFO_LEN);
    let ours = DhtNodeInfo {
        id: store.node_id,
        peer: *our_peer,
        port: store.port,
    };
    if !verify_node_id(&ours.id, our_peer, store.port) {
        return Err(Error::Peer);
    }
    out.extend_from_slice(&ours.encode());
    for node in &nodes {
        out.extend_from_slice(&node.info.encode());
    }
    let written = out.len();
    std::fs::write(path, &out).map_err(|_| Error::State)?;
    Ok(written)
}

/// Load a DHT store. The first record is adopted only when its peer matches
/// `our_peer`; otherwise it is processed as a routing-table node using the
/// supplied defaults.
pub fn load_dht_store(
    path: &Path,
    our_peer: &[u8; 32],
    default_id: NodeId,
    default_port: u16,
    now: u64,
) -> Result<DhtStore, Error> {
    let bytes = std::fs::read(path).map_err(|_| Error::State)?;
    let max = (MAX_ROUTING_NODES + 1) * MAX_NODE_INFO_LEN;
    if bytes.len() > max {
        return Err(Error::Limit);
    }
    if bytes.len() % MAX_NODE_INFO_LEN != 0 {
        return Err(Error::State);
    }
    let mut chunks = bytes.as_chunks::<MAX_NODE_INFO_LEN>().0.iter();
    let mut node_id = default_id;
    let mut port = default_port;
    let mut records: Vec<&[u8; MAX_NODE_INFO_LEN]> = chunks.by_ref().collect();
    if let Some(first) = records.first() {
        let info = DhtNodeInfo::decode((*first).as_slice())?;
        if &info.peer == our_peer {
            node_id = info.id;
            port = info.port;
            records.remove(0);
        }
    }
    let mut table = RoutingTable::new(node_id, now);
    for record in records {
        let info = DhtNodeInfo::decode((*record).as_slice())?;
        if info.id != node_id {
            table.add(info, now);
        }
    }
    Ok(DhtStore {
        node_id,
        port,
        table,
    })
}
