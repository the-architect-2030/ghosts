//! Live established destination ratchet lifecycle: ACK responses/requests,
//! DeliveryStatus receipts, NextKey rotation, tunnel-delivered garlic cloves
//! and termination control blocks.
use super::*;

impl LiveNode {
    pub(super) fn register_destination_session(
        &mut self,
        local: Hash32,
        remote: Hash32,
        sid: SessionId,
    ) {
        if let Some(old) = self.destination_sessions.insert((local, remote), sid)
            && old != sid
            && let Some(destination) = self.local_destinations.get_mut(&local)
        {
            destination.sessions.remove(old);
        }
        self.destination_session_runtime
            .insert((local, remote), DestinationSessionRuntime::default());
    }

    fn remove_destination_session(&mut self, local: Hash32, remote: Hash32, sid: SessionId) {
        if self.destination_sessions.get(&(local, remote)) == Some(&sid) {
            self.destination_sessions.remove(&(local, remote));
            self.destination_session_runtime.remove(&(local, remote));
        }
        if let Some(destination) = self.local_destinations.get_mut(&local) {
            destination.sessions.remove(sid);
        }
    }

    /// Verified live session status; `None` when no active generation exists.
    pub fn destination_session_status(
        &self,
        local_destination: Hash32,
        remote_destination: Hash32,
    ) -> Option<DestinationSessionStatus> {
        let sid = *self
            .destination_sessions
            .get(&(local_destination, remote_destination))?;
        let runtime = self
            .destination_session_runtime
            .get(&(local_destination, remote_destination))
            .cloned()
            .unwrap_or_default();
        let position = self
            .local_destinations
            .get(&local_destination)
            .and_then(|destination| destination.sessions.send_position(sid));
        Some(DestinationSessionStatus {
            session_id: sid.get(),
            rotation_pending: runtime.rotation_pending,
            forward_sent: runtime.forward_sent,
            reverse_sent: runtime.reverse_sent,
            rotations_completed: runtime.rotations_completed,
            ack_requests_sent: runtime.ack_requests_sent,
            acks_confirmed: runtime.acks_confirmed,
            acks_sent: runtime.acks_sent,
            statuses_requested: runtime.statuses_requested,
            statuses_confirmed: runtime.statuses_confirmed,
            statuses_sent: runtime.statuses_sent,
            receipts_timed_out: runtime.receipts_timed_out,
            forwarded_cloves: runtime.forwarded_cloves,
            send_tagset: position.map_or(0, |position| position.tagset),
            send_index: position.map_or(0, |position| position.index),
        })
    }

    pub(super) fn send_destination_payload_wire(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        wire: &[u8],
        wall: Timestamp,
    ) -> Result<(), LiveError> {
        let info = self
            .remote_destinations
            .get(&remote_destination)
            .cloned()
            .ok_or(LiveError::NotConfigured)?;
        if info.leases.is_empty() {
            return Err(LiveError::NotConfigured);
        }
        let lease_index = {
            let cursor = self
                .remote_lease_cursor
                .entry(remote_destination)
                .or_insert(0);
            let index = *cursor % info.leases.len();
            *cursor = cursor.wrapping_add(1);
            index
        };
        let (gateway, tunnel) = info.leases[lease_index];
        let outer = Message::new(
            Kind::Garlic,
            Self::random_message_id()?,
            Timestamp::from_millis(wall.millis().saturating_add(60_000)),
            wire,
        )?;
        self.send_to_lease_for(Some(local_destination), gateway, tunnel, &outer)?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn seal_destination_clove_wire(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        delivery: GarlicDelivery,
        kind: Kind,
        id: MessageId,
        expires: Timestamp,
        payload: &[u8],
        ask: bool,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<Vec<u8>, LiveError> {
        let sid = *self
            .destination_sessions
            .get(&(local_destination, remote_destination))
            .ok_or(LiveError::NotConfigured)?;
        let inner = Message::new(kind, id, expires, payload)?;
        let clove = Clove {
            delivery,
            message: inner,
        };
        let destination = self
            .local_destinations
            .get_mut(&local_destination)
            .ok_or(LiveError::NotConfigured)?;
        let outgoing = destination
            .sessions
            .seal(
                sid,
                &[clove],
                ask,
                DESTINATION_SESSION_WIRE_BUDGET,
                wall,
                mono,
            )
            .map_err(|_| LiveError::Encrypted)?;
        let bytes = outgoing.bytes().to_vec();
        outgoing.commit();
        Ok(bytes)
    }

    fn seal_destination_empty_wire(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        ask: bool,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<Option<Vec<u8>>, LiveError> {
        let sid = *self
            .destination_sessions
            .get(&(local_destination, remote_destination))
            .ok_or(LiveError::NotConfigured)?;
        let destination = self
            .local_destinations
            .get_mut(&local_destination)
            .ok_or(LiveError::NotConfigured)?;
        let Ok(outgoing) =
            destination
                .sessions
                .seal(sid, &[], ask, DESTINATION_SESSION_WIRE_BUDGET, wall, mono)
        else {
            return Ok(None);
        };
        let bytes = outgoing.bytes().to_vec();
        outgoing.commit();
        Ok(Some(bytes))
    }

    fn send_destination_ack_only(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<bool, LiveError> {
        let Some(wire) = self.seal_destination_empty_wire(
            local_destination,
            remote_destination,
            false,
            wall,
            mono,
        )?
        else {
            return Ok(false);
        };
        self.send_destination_payload_wire(local_destination, remote_destination, &wire, wall)?;
        if let Some(runtime) = self
            .destination_session_runtime
            .get_mut(&(local_destination, remote_destination))
        {
            runtime.acks_sent = runtime.acks_sent.saturating_add(1);
            runtime.last_activity = Some(Instant::now());
        }
        Ok(true)
    }

    pub(super) fn send_destination_control(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        control: SessionControl,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<(), LiveError> {
        let sid = *self
            .destination_sessions
            .get(&(local_destination, remote_destination))
            .ok_or(LiveError::NotConfigured)?;
        let wire = {
            let destination = self
                .local_destinations
                .get_mut(&local_destination)
                .ok_or(LiveError::NotConfigured)?;
            destination
                .sessions
                .control(sid, control, DESTINATION_SESSION_WIRE_BUDGET, mono)
                .map_err(|_| LiveError::Encrypted)?
        };
        self.send_destination_payload_wire(local_destination, remote_destination, &wire, wall)?;
        let now = Instant::now();
        if let Some(runtime) = self
            .destination_session_runtime
            .get_mut(&(local_destination, remote_destination))
        {
            runtime.last_activity = Some(now);
            match control {
                SessionControl::Forward => {
                    runtime.forward_sent = runtime.forward_sent.saturating_add(1);
                    runtime.last_rotation_attempt = Some(now);
                    runtime.rotation_pending = true;
                }
                SessionControl::Reverse => {
                    runtime.reverse_sent = runtime.reverse_sent.saturating_add(1);
                }
            }
        }
        Ok(())
    }

    pub(super) fn maybe_rotate_destination_session(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<(), LiveError> {
        let Some(sid) = self
            .destination_sessions
            .get(&(local_destination, remote_destination))
            .copied()
        else {
            return Ok(());
        };
        let near_limit = self
            .local_destinations
            .get(&local_destination)
            .and_then(|destination| destination.sessions.send_position(sid))
            .is_some_and(|position| position.index >= DESTINATION_ROTATION_TAG_THRESHOLD);
        if !near_limit {
            return Ok(());
        }
        let now = Instant::now();
        let should_send = {
            let runtime = self
                .destination_session_runtime
                .entry((local_destination, remote_destination))
                .or_default();
            if runtime.rotation_pending {
                runtime
                    .last_rotation_attempt
                    .is_none_or(|last| now.duration_since(last) >= DESTINATION_ROTATION_RETRY)
            } else {
                true
            }
        };
        if should_send {
            self.send_destination_control(
                local_destination,
                remote_destination,
                SessionControl::Forward,
                wall,
                mono,
            )?;
        }
        Ok(())
    }

    /// Explicitly start a live NextKey forward rotation for a destination
    /// session. The peer answers with its reverse key control automatically.
    pub fn rotate_destination_session(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
    ) -> Result<(), LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        let wall = self.wall()?;
        let mono = self.mono()?;
        self.send_destination_control(
            local_destination,
            remote_destination,
            SessionControl::Forward,
            wall,
            mono,
        )
    }

    /// Send an empty encrypted ACK request and track the returning ACK receipt.
    pub fn request_destination_ack(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
    ) -> Result<(), LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        let wall = self.wall()?;
        let mono = self.mono()?;
        let wire = self
            .seal_destination_empty_wire(local_destination, remote_destination, true, wall, mono)?
            .ok_or(LiveError::Encrypted)?;
        self.send_destination_payload_wire(local_destination, remote_destination, &wire, wall)?;
        let now = Instant::now();
        if let Some(runtime) = self
            .destination_session_runtime
            .get_mut(&(local_destination, remote_destination))
        {
            runtime.last_ack_request = Some(now);
            runtime.ack_requests_sent = runtime.ack_requests_sent.saturating_add(1);
            runtime.last_activity = Some(now);
        }
        Ok(())
    }

    /// Allocate a DeliveryStatus receipt token bound to this session
    /// generation. A peer-provided local DeliveryStatus clove with this token
    /// confirms it; expired tokens remain spent.
    pub fn request_destination_status(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
    ) -> Result<MessageId, LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        let sid = *self
            .destination_sessions
            .get(&(local_destination, remote_destination))
            .ok_or(LiveError::NotConfigured)?;
        let mono = self.mono()?;
        let token = {
            let destination = self
                .local_destinations
                .get_mut(&local_destination)
                .ok_or(LiveError::NotConfigured)?;
            destination
                .sessions
                .request_status(sid, mono)
                .map_err(|_| LiveError::Encrypted)?
        };
        if let Some(runtime) = self
            .destination_session_runtime
            .get_mut(&(local_destination, remote_destination))
        {
            runtime.statuses_requested = runtime.statuses_requested.saturating_add(1);
            runtime.last_activity = Some(Instant::now());
        }
        Ok(token)
    }

    /// Seal and send a local DeliveryStatus clove carrying `token` to the peer.
    pub fn send_destination_status(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        token: MessageId,
    ) -> Result<(), LiveError> {
        if token.value() == 0 {
            return Err(LiveError::Config);
        }
        let local_destination = self.note_destination_activity(local_destination);
        let wall = self.wall()?;
        let mono = self.mono()?;
        let expires = Timestamp::from_millis(wall.millis().saturating_add(60_000));
        let body = delivery_status(token, wall);
        let wire = self.seal_destination_clove_wire(
            local_destination,
            remote_destination,
            GarlicDelivery::Local,
            Kind::DeliveryStatus,
            Self::random_message_id()?,
            expires,
            &body,
            false,
            wall,
            mono,
        )?;
        self.send_destination_payload_wire(local_destination, remote_destination, &wire, wall)?;
        if let Some(runtime) = self
            .destination_session_runtime
            .get_mut(&(local_destination, remote_destination))
        {
            runtime.statuses_sent = runtime.statuses_sent.saturating_add(1);
            runtime.last_activity = Some(Instant::now());
        }
        Ok(())
    }

    /// Seal and send one explicit garlic clove (for example a tunnel-delivered
    /// reply clove) through an established destination session.
    pub fn send_destination_clove(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
        delivery: GarlicDelivery,
        message: &Message<'_>,
    ) -> Result<(), LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        let wall = self.wall()?;
        let mono = self.mono()?;
        let wire = self.seal_destination_clove_wire(
            local_destination,
            remote_destination,
            delivery,
            message.kind(),
            message.id(),
            message.expires(),
            message.payload(),
            false,
            wall,
            mono,
        )?;
        self.send_destination_payload_wire(local_destination, remote_destination, &wire, wall)?;
        if let Some(runtime) = self
            .destination_session_runtime
            .get_mut(&(local_destination, remote_destination))
        {
            runtime.last_activity = Some(Instant::now());
        }
        Ok(())
    }

    /// Send a termination control block and remove the local session mapping.
    pub fn terminate_destination_session(
        &mut self,
        local_destination: Hash32,
        remote_destination: Hash32,
    ) -> Result<(), LiveError> {
        let local_destination = self.note_destination_activity(local_destination);
        let wall = self.wall()?;
        let mono = self.mono()?;
        let sid = *self
            .destination_sessions
            .get(&(local_destination, remote_destination))
            .ok_or(LiveError::NotConfigured)?;
        let wire = {
            let destination = self
                .local_destinations
                .get_mut(&local_destination)
                .ok_or(LiveError::NotConfigured)?;
            destination
                .sessions
                .terminate(sid, DESTINATION_SESSION_WIRE_BUDGET, mono)
                .map_err(|_| LiveError::Encrypted)?
        };
        self.send_destination_payload_wire(local_destination, remote_destination, &wire, wall)?;
        self.remove_destination_session(local_destination, remote_destination, sid);
        Ok(())
    }

    /// Process an established destination Garlic message, if any local
    /// destination owns its receive tag. Returns true when consumed.
    pub(super) fn open_existing_destination_message(
        &mut self,
        message: &Message<'_>,
        wall: Timestamp,
        mono: Monotonic,
    ) -> Result<bool, LiveError> {
        let local_hashes: Vec<Hash32> = self.local_destinations.keys().copied().collect();
        for local_hash in local_hashes {
            let mut owned_cloves: Vec<OwnedGarlicClove> = Vec::new();
            let mut response = AckResponse::NotRequested;
            let mut confirmed: Vec<SessionReceipt> = Vec::new();
            let mut termination = false;
            let mut forward = false;
            let mut reverse = false;
            let result = {
                let Some(destination) = self.local_destinations.get_mut(&local_hash) else {
                    continue;
                };
                destination
                    .sessions
                    .open(message, wall, mono, |sid, received| {
                        response = received.response;
                        confirmed = received.confirmed;
                        termination = received.payload.termination;
                        forward = received.payload.forward.is_some();
                        reverse = received.payload.reverse.is_some();
                        for clove in &received.payload.cloves {
                            owned_cloves.push(OwnedGarlicClove {
                                delivery: clove.delivery,
                                kind: clove.message.kind(),
                                id: clove.message.id(),
                                expires: clove.message.expires(),
                                payload: clove.message.payload().to_vec(),
                            });
                        }
                        sid
                    })
            };
            let Ok(sid) = result else {
                continue;
            };
            let remote = self
                .destination_sessions
                .iter()
                .find_map(|((local, remote), id)| {
                    (*local == local_hash && *id == sid).then_some(*remote)
                });
            if let Some(remote) = remote {
                let runtime = self
                    .destination_session_runtime
                    .entry((local_hash, remote))
                    .or_default();
                runtime.last_activity = Some(Instant::now());
                for receipt in &confirmed {
                    match receipt {
                        SessionReceipt::Ack(_) => {
                            runtime.acks_confirmed = runtime.acks_confirmed.saturating_add(1);
                        }
                        SessionReceipt::Status(_) => {
                            runtime.statuses_confirmed =
                                runtime.statuses_confirmed.saturating_add(1);
                        }
                    }
                }
            }
            let mut events = Vec::new();
            for clove in owned_cloves {
                match clove.delivery {
                    GarlicDelivery::Local => {
                        if clove.kind == Kind::DeliveryStatus {
                            continue;
                        }
                        if let Some(remote) = remote {
                            events.push(DestinationReceived {
                                destination: local_hash,
                                remote,
                                kind: clove.kind,
                                id: clove.id,
                                payload: clove.payload,
                            });
                        }
                    }
                    GarlicDelivery::Destination(destination_hash) => {
                        if destination_hash.as_bytes() == local_hash.as_bytes()
                            && let Some(remote) = remote
                        {
                            events.push(DestinationReceived {
                                destination: local_hash,
                                remote,
                                kind: clove.kind,
                                id: clove.id,
                                payload: clove.payload,
                            });
                        }
                    }
                    GarlicDelivery::Tunnel { gateway, id } => {
                        let inner =
                            Message::new(clove.kind, clove.id, clove.expires, &clove.payload)?;
                        if self
                            .send_to_lease_for(Some(local_hash), gateway, id, &inner)
                            .is_ok()
                            && let Some(remote) = remote
                        {
                            let runtime = self
                                .destination_session_runtime
                                .entry((local_hash, remote))
                                .or_default();
                            runtime.forwarded_cloves = runtime.forwarded_cloves.saturating_add(1);
                        }
                    }
                    GarlicDelivery::Router(target) => {
                        let inner =
                            Message::new(clove.kind, clove.id, clove.expires, &clove.payload)?;
                        let delivered = if self.by_peer.contains_key(&target)
                            || self.ssu2_handle(&target).is_some()
                        {
                            self.send_i2np(target, &inner).is_ok()
                        } else {
                            self.send_via_tunnel_for(Some(local_hash), target, &inner)
                                .is_ok_and(|cells| cells > 0)
                        };
                        if delivered && let Some(remote) = remote {
                            let runtime = self
                                .destination_session_runtime
                                .entry((local_hash, remote))
                                .or_default();
                            runtime.forwarded_cloves = runtime.forwarded_cloves.saturating_add(1);
                        }
                    }
                }
            }
            if !events.is_empty() {
                self.deliver_destination_events(events)?;
            }
            if termination {
                if let Some(remote) = remote {
                    self.remove_destination_session(local_hash, remote, sid);
                }
                return Ok(true);
            }
            if let Some(remote) = remote {
                if response == AckResponse::Queued
                    && let Err(error) =
                        self.send_destination_ack_only(local_hash, remote, wall, mono)
                {
                    self.note_log(
                        "warn",
                        "garlic",
                        format!("destination ACK response failed: {error:?}"),
                    );
                }
                if forward
                    && let Err(error) = self.send_destination_control(
                        local_hash,
                        remote,
                        SessionControl::Reverse,
                        wall,
                        mono,
                    )
                {
                    self.note_log(
                        "warn",
                        "garlic",
                        format!("destination reverse key response failed: {error:?}"),
                    );
                }
                if reverse
                    && let Some(runtime) = self
                        .destination_session_runtime
                        .get_mut(&(local_hash, remote))
                {
                    runtime.rotation_pending = false;
                    runtime.rotations_completed = runtime.rotations_completed.saturating_add(1);
                }
                let _ = self.maybe_rotate_destination_session(local_hash, remote, wall, mono);
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Per-poll maintenance: expire receipts/sessions and retry pending
    /// rotations near tagset exhaustion.
    pub(super) fn destination_session_tick(&mut self) -> Result<(), LiveError> {
        let wall = self.wall()?;
        let mono = self.mono()?;
        let local_hashes: Vec<Hash32> = self.local_destinations.keys().copied().collect();
        let mut timeout_counts: BTreeMap<(Hash32, Hash32), u64> = BTreeMap::new();
        for local in &local_hashes {
            let timeouts = {
                let Some(destination) = self.local_destinations.get_mut(local) else {
                    continue;
                };
                destination.sessions.expire(mono).unwrap_or_default()
            };
            for (owner, _) in timeouts {
                if let Some(((pair_local, remote), _)) = self
                    .destination_sessions
                    .iter()
                    .find(|((pair_local, _), id)| pair_local == local && **id == owner)
                {
                    *timeout_counts.entry((*pair_local, *remote)).or_default() += 1;
                }
            }
        }
        for (pair, count) in timeout_counts {
            if let Some(runtime) = self.destination_session_runtime.get_mut(&pair) {
                runtime.receipts_timed_out = runtime.receipts_timed_out.saturating_add(count);
            }
        }
        let pairs: Vec<((Hash32, Hash32), SessionId)> = self
            .destination_sessions
            .iter()
            .map(|(pair, id)| (*pair, *id))
            .collect();
        let mut removed = Vec::new();
        let mut rotate = Vec::new();
        let now = Instant::now();
        for ((local, remote), sid) in pairs {
            let active = self
                .local_destinations
                .get(&local)
                .is_some_and(|destination| destination.sessions.contains(sid));
            if !active {
                removed.push((local, remote, sid));
                continue;
            }
            let near_limit = self
                .local_destinations
                .get(&local)
                .and_then(|destination| destination.sessions.send_position(sid))
                .is_some_and(|position| position.index >= DESTINATION_ROTATION_TAG_THRESHOLD);
            if near_limit {
                let runtime = self
                    .destination_session_runtime
                    .entry((local, remote))
                    .or_default();
                if !runtime.rotation_pending
                    || runtime
                        .last_rotation_attempt
                        .is_none_or(|last| now.duration_since(last) >= DESTINATION_ROTATION_RETRY)
                {
                    rotate.push((local, remote));
                }
            }
        }
        for (local, remote, sid) in removed {
            self.remove_destination_session(local, remote, sid);
        }
        for (local, remote) in rotate {
            let _ =
                self.send_destination_control(local, remote, SessionControl::Forward, wall, mono);
        }
        Ok(())
    }
}
