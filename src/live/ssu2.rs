//! Live SSU2 UDP transport embedded in the shared router event loop and
//! RouterEngine session manager.
use super::*;
use ghosts_transport::ssu2::{
    blocks::{self, Block},
    fragments::{self, Reassembly},
    handshake::{Initiator, InitiatorReply, Responder, ResponderOptions, ResponderReply},
    packet::{MAX_BODY, Receiver},
    reachability::{PeerTests, ReachStatus, Reachability, RelayTable, TokenTable},
    recovery::Window,
    reliable::encode_ack,
};

const SSU2_MAX_DATAGRAM: usize = 1200;

fn ack_block(receiver: &Receiver) -> Option<Vec<u8>> {
    let body = encode_ack(receiver.acknowledged()).ok()?;
    let mut out = vec![blocks::ACK];
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    Some(out)
}

fn window_max_body(max_datagram: usize) -> usize {
    max_datagram.saturating_sub(32).clamp(8, MAX_BODY)
}

fn pad_minimum(mut body: Vec<u8>) -> Result<Vec<u8>, LiveError> {
    if body.len() < 8 {
        let pad = blocks::padding(8 - body.len())?;
        body.extend_from_slice(&pad);
    }
    Ok(body)
}

enum Ssu2PeerState {
    InitiatorWaitReply {
        initiator: Initiator,
        handle: Handle,
        remote_id: RouterHash,
    },
    ResponderWaitConfirmed {
        responder: Responder,
    },
    Data {
        window: Window,
        receiver: Receiver,
        reassembly: Reassembly,
        peer: RouterHash,
        handle: Handle,
    },
}

struct Ssu2Peer {
    state: Ssu2PeerState,
    last: Instant,
}

pub(super) struct Ssu2Runtime {
    socket: mio::net::UdpSocket,
    listen_addr: SocketAddr,
    peers: BTreeMap<SocketAddr, Ssu2Peer>,
    by_peer: BTreeMap<RouterHash, SocketAddr>,
    tokens: TokenTable,
    relays: RelayTable,
    remote_relay_tags: BTreeMap<RouterHash, u32>,
    peer_tests: PeerTests,
    reachability: Reachability,
    pending_paths: BTreeMap<u32, [u8; 8]>,
    max_datagram: usize,
}

impl Ssu2Runtime {
    pub(super) fn new(
        socket: mio::net::UdpSocket,
        listen_addr: SocketAddr,
    ) -> Result<Self, LiveError> {
        Ok(Self {
            socket,
            listen_addr,
            peers: BTreeMap::new(),
            by_peer: BTreeMap::new(),
            tokens: TokenTable::new(),
            relays: RelayTable::new(),
            remote_relay_tags: BTreeMap::new(),
            peer_tests: PeerTests::new(),
            reachability: Reachability::new(),
            pending_paths: BTreeMap::new(),
            max_datagram: SSU2_MAX_DATAGRAM,
        })
    }
}

impl LiveNode {
    pub fn ssu2_listener_addr(&self) -> Option<SocketAddr> {
        self.ssu2.as_ref().map(|runtime| runtime.listen_addr)
    }

    pub fn ssu2_relay_tag(&self, peer: &RouterHash) -> Option<u32> {
        self.ssu2.as_ref()?.remote_relay_tags.get(peer).copied()
    }

    pub fn ssu2_reachability(&self, ipv6: bool) -> Option<ReachStatus> {
        Some(self.ssu2.as_ref()?.reachability.status(ipv6))
    }

    pub fn ssu2_active_peer_tests(&self) -> Option<usize> {
        Some(self.ssu2.as_ref()?.peer_tests.len())
    }

    /// Send an authenticated PathChallenge to an established SSU2 peer. A
    /// matching PathResponse records a successful IPv4/IPv6 reachability probe.
    pub fn send_ssu2_path_challenge(&mut self, peer: &RouterHash) -> Result<(), LiveError> {
        let mono = self.mono()?;
        let runtime = self.ssu2.as_mut().ok_or(LiveError::NotConfigured)?;
        let addr = *runtime.by_peer.get(peer).ok_or(LiveError::NotConnected)?;
        let nonce = runtime
            .peer_tests
            .begin(*peer, addr, 0, mono)
            .map_err(|_| LiveError::Capacity)?;
        let tail: [u8; 4] =
            ghosts_crypto::modern::rng::random_array().map_err(|_| LiveError::Entropy)?;
        let mut value = [0u8; 8];
        value[..4].copy_from_slice(&nonce.to_be_bytes());
        value[4..].copy_from_slice(&tail);
        runtime.pending_paths.insert(nonce, value);
        let Some(entry) = runtime.peers.get_mut(&addr) else {
            return Err(LiveError::NotConnected);
        };
        let Ssu2PeerState::Data { window, .. } = &mut entry.state else {
            return Err(LiveError::NotConnected);
        };
        let body = pad_minimum(blocks::path_challenge(value))?;
        let packet = window.send_control(&body, mono)?;
        runtime.socket.send_to(&packet, addr)?;
        Ok(())
    }

    pub(super) fn ssu2_established_peers(&self) -> Vec<RouterHash> {
        let Some(runtime) = self.ssu2.as_ref() else {
            return Vec::new();
        };
        runtime
            .by_peer
            .iter()
            .filter_map(|(peer, addr)| {
                let entry = runtime.peers.get(addr)?;
                matches!(entry.state, Ssu2PeerState::Data { .. }).then_some(*peer)
            })
            .collect()
    }

    pub(super) fn ssu2_established_socket_endpoints(&self) -> Vec<(RouterHash, SocketAddr)> {
        let Some(runtime) = self.ssu2.as_ref() else {
            return Vec::new();
        };
        runtime
            .by_peer
            .iter()
            .filter_map(|(peer, addr)| {
                let entry = runtime.peers.get(addr)?;
                matches!(entry.state, Ssu2PeerState::Data { .. }).then_some((*peer, *addr))
            })
            .collect()
    }

    pub(super) fn ssu2_established_endpoints(&self) -> Vec<(RouterHash, IpAddr)> {
        let Some(runtime) = self.ssu2.as_ref() else {
            return Vec::new();
        };
        runtime
            .by_peer
            .iter()
            .filter_map(|(peer, addr)| {
                let entry = runtime.peers.get(addr)?;
                matches!(entry.state, Ssu2PeerState::Data { .. }).then_some((*peer, addr.ip()))
            })
            .collect()
    }

    pub(super) fn ssu2_handle(&self, peer: &RouterHash) -> Option<Handle> {
        let runtime = self.ssu2.as_ref()?;
        let addr = runtime.by_peer.get(peer)?;
        match &runtime.peers.get(addr)?.state {
            Ssu2PeerState::Data { handle, .. } => Some(*handle),
            _ => None,
        }
    }

    pub fn connect_ssu2(
        &mut self,
        remote_record: Vec<u8>,
        target: SocketAddr,
    ) -> Result<RouterHash, LiveError> {
        if self.ssu2.is_none() {
            return Err(LiveError::NotConfigured);
        }
        let wall = self.wall()?;
        let mono = self.mono()?;
        let info = RouterInfo::parse(&remote_record)?;
        info.verify_envelope(
            self.network(),
            wall,
            Duration::from_secs(90 * 60),
            Duration::from_secs(120),
        )?;
        let remote_id = RouterHash::from_bytes(*info.identity().ident_hash().as_bytes());
        if self.ssu2_handle(&remote_id).is_some() {
            return Err(LiveError::Capacity);
        }
        let handle = self.engine.reserve_session(remote_id, Mode::Ssu2, mono)?;
        let (initiator, request) = Initiator::start(
            self.engine.encryption_key(),
            &self.local_record,
            &remote_record,
            self.network(),
            wall,
            [0; 8],
            0,
        )?;
        let runtime = self.ssu2.as_mut().ok_or(LiveError::NotConfigured)?;
        runtime.socket.send_to(&request, target)?;
        runtime.peers.insert(
            target,
            Ssu2Peer {
                state: Ssu2PeerState::InitiatorWaitReply {
                    initiator,
                    handle,
                    remote_id,
                },
                last: Instant::now(),
            },
        );
        Ok(remote_id)
    }

    pub(super) fn ssu2_send_transport(
        &mut self,
        peer: RouterHash,
        bytes: &[u8],
        _expires: Timestamp,
    ) -> Result<(), LiveError> {
        let mono = self.mono()?;
        let runtime = self.ssu2.as_mut().ok_or(LiveError::NotConfigured)?;
        let addr = *runtime.by_peer.get(&peer).ok_or(LiveError::NotConnected)?;
        let message = Message::parse(Format::Transport, bytes)?;
        let limit = runtime.max_datagram.saturating_sub(128).clamp(12, MAX_BODY);
        let parts = fragments::fragment(&message, limit)?;
        let max_body = window_max_body(runtime.max_datagram);
        let packets = {
            let Some(entry) = runtime.peers.get_mut(&addr) else {
                return Err(LiveError::NotConnected);
            };
            let Ssu2PeerState::Data {
                window, receiver, ..
            } = &mut entry.state
            else {
                return Err(LiveError::NotConnected);
            };
            let ack = ack_block(receiver);
            let mut packets = Vec::new();
            for (index, part) in parts.into_iter().enumerate() {
                let mut body = part.to_vec();
                if index == 0
                    && let Some(ack) = &ack
                    && body.len() + ack.len() <= max_body
                {
                    body.extend_from_slice(ack);
                }
                let body = pad_minimum(body)?;
                packets.push(window.send(&body, mono)?);
            }
            packets
        };
        for packet in packets {
            runtime.socket.send_to(&packet, addr)?;
        }
        Ok(())
    }

    pub(super) fn ssu2_readable(&mut self) -> Result<(), LiveError> {
        let Some(mut runtime) = self.ssu2.take() else {
            return Ok(());
        };
        let result = (|| -> Result<(), LiveError> {
            loop {
                let mut buffer = [0u8; 2048];
                match runtime.socket.recv_from(&mut buffer) {
                    Ok((n, addr)) => {
                        if n <= runtime.max_datagram {
                            let _ = self.process_ssu2_datagram(&mut runtime, addr, &buffer[..n]);
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(())
        })();
        self.ssu2 = Some(runtime);
        result
    }

    fn process_ssu2_datagram(
        &mut self,
        runtime: &mut Ssu2Runtime,
        addr: SocketAddr,
        packet: &[u8],
    ) -> Result<(), LiveError> {
        let wall = self.wall()?;
        let mono = self.mono()?;
        if let Some(peer) = runtime.peers.remove(&addr) {
            let (next, result) = match peer.state {
                Ssu2PeerState::InitiatorWaitReply {
                    mut initiator,
                    handle,
                    remote_id,
                } => match initiator.open_reply(packet, wall)? {
                    InitiatorReply::Retry(request) => {
                        runtime.socket.send_to(&request, addr)?;
                        (
                            Some(Ssu2PeerState::InitiatorWaitReply {
                                initiator,
                                handle,
                                remote_id,
                            }),
                            Ok(()),
                        )
                    }
                    InitiatorReply::Confirmed {
                        packet: confirmed,
                        established,
                    } => {
                        runtime.socket.send_to(&confirmed, addr)?;
                        let result = (|| -> Result<Ssu2PeerState, LiveError> {
                            self.engine.establish_session(handle, remote_id, mono)?;
                            let (sender, receiver) = established.data_phase();
                            let window =
                                Window::new(sender, window_max_body(runtime.max_datagram))?;
                            let reassembly =
                                Reassembly::new(64, 256 * 1024).map_err(|_| LiveError::Capacity)?;
                            runtime.by_peer.insert(remote_id, addr);
                            Ok(Ssu2PeerState::Data {
                                window,
                                receiver,
                                reassembly,
                                peer: remote_id,
                                handle,
                            })
                        })();
                        match result {
                            Ok(state) => (Some(state), Ok(())),
                            Err(error) => (None, Err(error)),
                        }
                    }
                },
                Ssu2PeerState::ResponderWaitConfirmed { responder } => {
                    match responder.finish(packet, wall) {
                        Ok(established) => {
                            let result = (|| -> Result<Ssu2PeerState, LiveError> {
                                let remote_id = established.remote_id();
                                let handle =
                                    self.engine.reserve_session(remote_id, Mode::Ssu2, mono)?;
                                self.engine.establish_session(handle, remote_id, mono)?;
                                let (sender, receiver) = established.data_phase();
                                let window =
                                    Window::new(sender, window_max_body(runtime.max_datagram))?;
                                let reassembly = Reassembly::new(64, 256 * 1024)
                                    .map_err(|_| LiveError::Capacity)?;
                                runtime.by_peer.insert(remote_id, addr);
                                Ok(Ssu2PeerState::Data {
                                    window,
                                    receiver,
                                    reassembly,
                                    peer: remote_id,
                                    handle,
                                })
                            })();
                            match result {
                                Ok(state) => (Some(state), Ok(())),
                                Err(error) => (None, Err(error)),
                            }
                        }
                        Err(error) => (None, Err(error.into())),
                    }
                }
                Ssu2PeerState::Data {
                    mut window,
                    mut receiver,
                    mut reassembly,
                    peer,
                    handle,
                } => {
                    let mut keep = true;
                    let observed_ip = addr.ip();
                    let result = (|| -> Result<(), LiveError> {
                        let opened = receiver.open(packet)?;
                        let decoded = blocks::decode(&opened.body).map_err(|_| {
                            LiveError::Ssu2(ghosts_transport::ssu2::packet::Error::Block)
                        })?;
                        let mut i2np_bodies: Vec<(u8, Vec<u8>)> = Vec::new();
                        let mut controller: Vec<Vec<u8>> = Vec::new();
                        let mut had_payload = false;
                        for block in decoded {
                            match block {
                                Block::Ack(numbers) => {
                                    if let Ok(ack) = encode_ack(&numbers) {
                                        let _ = window.acknowledge(&ack, mono);
                                    }
                                }
                                Block::RelayTagRequest => {
                                    if let Ok(tag) = runtime.relays.reserve(peer, addr, mono) {
                                        controller.push(blocks::relay_tag(tag));
                                    }
                                }
                                Block::RelayTag(tag) => {
                                    runtime.remote_relay_tags.insert(peer, tag);
                                }
                                Block::PathChallenge(value) => {
                                    controller.push(blocks::path_response(value));
                                }
                                Block::PathResponse(value) => {
                                    let nonce = u32::from_be_bytes(
                                        value[..4].try_into().expect("path nonce"),
                                    );
                                    if runtime.pending_paths.get(&nonce) == Some(&value) {
                                        runtime.pending_paths.remove(&nonce);
                                        if runtime
                                            .peer_tests
                                            .answer(nonce, peer, addr, 1, mono)
                                            .is_ok()
                                        {
                                            let _ = runtime.reachability.record_test(
                                                addr.is_ipv6(),
                                                true,
                                                mono,
                                            );
                                        }
                                    }
                                }
                                Block::I2np(body) => {
                                    had_payload = true;
                                    i2np_bodies.push((3, body.to_vec()));
                                }
                                Block::FirstFragment(body) => {
                                    had_payload = true;
                                    i2np_bodies.push((4, body.to_vec()));
                                }
                                Block::FollowOnFragment(body) => {
                                    had_payload = true;
                                    i2np_bodies.push((5, body.to_vec()));
                                }
                                Block::Termination { .. } => keep = false,
                                _ => {}
                            }
                        }
                        for (kind, body) in i2np_bodies {
                            if kind == 3 {
                                self.process_transport_message(peer, observed_ip, &body, wall)?;
                            } else if let Some(complete) = reassembly
                                .push(kind, &body, mono, wall)
                                .map_err(|_| LiveError::Capacity)?
                            {
                                self.process_transport_message(peer, observed_ip, &complete, wall)?;
                            }
                        }
                        if keep
                            && had_payload
                            && let Some(ack) = ack_block(&receiver)
                        {
                            let body = pad_minimum(ack)?;
                            let response = window.send_control(&body, mono)?;
                            runtime.socket.send_to(&response, addr)?;
                        }
                        for block in controller {
                            let body = pad_minimum(block)?;
                            let response = window.send_control(&body, mono)?;
                            runtime.socket.send_to(&response, addr)?;
                        }
                        Ok(())
                    })();
                    let next = if result.is_ok() && keep {
                        Some(Ssu2PeerState::Data {
                            window,
                            receiver,
                            reassembly,
                            peer,
                            handle,
                        })
                    } else {
                        let _ = self.engine.disconnect_session(handle, mono);
                        let _ = peer;
                        None
                    };
                    (next, result)
                }
            };
            if let Some(state) = next {
                runtime.peers.insert(
                    addr,
                    Ssu2Peer {
                        state,
                        last: Instant::now(),
                    },
                );
            } else if let Some(old) = runtime
                .by_peer
                .iter()
                .find_map(|(id, a)| (*a == addr).then_some(*id))
            {
                runtime.by_peer.remove(&old);
                runtime.remote_relay_tags.remove(&old);
            }
            return result;
        }
        let token = runtime
            .tokens
            .token_for(addr, mono)
            .map_err(|_| LiveError::Config)?;
        let options = ResponderOptions::new(token);
        match Responder::accept(
            self.engine.encryption_key(),
            &self.local_record,
            packet,
            self.network(),
            wall,
            &options,
        )? {
            ResponderReply::Retry(retry) => {
                runtime.socket.send_to(&retry, addr)?;
            }
            ResponderReply::Created(responder, created) => {
                let _ = runtime.tokens.accept(token, addr, mono);
                runtime.socket.send_to(&created, addr)?;
                runtime.peers.insert(
                    addr,
                    Ssu2Peer {
                        state: Ssu2PeerState::ResponderWaitConfirmed {
                            responder: *responder,
                        },
                        last: Instant::now(),
                    },
                );
            }
        }
        Ok(())
    }

    pub(super) fn ssu2_tick(&mut self) -> Result<(), LiveError> {
        if self.ssu2.is_none() {
            return Ok(());
        }
        let mono = self.mono()?;
        let Some(mut runtime) = self.ssu2.take() else {
            return Ok(());
        };
        let now = Instant::now();
        let mut retries = Vec::new();
        let mut failed = Vec::new();
        for (&addr, peer) in &mut runtime.peers {
            if let Ssu2PeerState::Data { window, .. } = &mut peer.state {
                match window.retry(mono) {
                    Ok(Some(packet)) => retries.push((addr, packet)),
                    Ok(None) => {}
                    Err(_) => failed.push(addr),
                }
            }
        }
        for (addr, packet) in retries {
            let _ = runtime.socket.send_to(&packet, addr);
        }
        let stale: Vec<SocketAddr> = runtime
            .peers
            .iter()
            .filter_map(|(addr, peer)| {
                let handshake = !matches!(peer.state, Ssu2PeerState::Data { .. });
                (handshake && now.duration_since(peer.last) > Duration::from_secs(10))
                    .then_some(*addr)
            })
            .collect();
        failed.extend(stale);
        for addr in failed {
            if let Some(peer) = runtime.peers.remove(&addr) {
                if let Ssu2PeerState::Data { handle, .. } = peer.state {
                    let _ = self.engine.disconnect_session(handle, mono);
                }
                if let Some(old) = runtime
                    .by_peer
                    .iter()
                    .find_map(|(id, a)| (*a == addr).then_some(*id))
                {
                    runtime.by_peer.remove(&old);
                    runtime.remote_relay_tags.remove(&old);
                }
            }
        }
        self.ssu2 = Some(runtime);
        Ok(())
    }
}
