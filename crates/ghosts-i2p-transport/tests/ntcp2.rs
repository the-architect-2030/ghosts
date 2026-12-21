use ghosts_i2p_core::{
    encoding::{Limits, base64_encode},
    limits::{Budget, Quota},
    time::{Monotonic, Timestamp},
    wire::{MessageId, RouterHash},
};
use ghosts_i2p_crypto::modern::x25519::X25519Private;
use ghosts_i2p_protocol::{
    i2np::{Format, Kind, Message, Payload},
    identity::{KeyRole, PrivateKeys},
};
use ghosts_i2p_transport::{
    manager::{Manager, Mode, Policy},
    ntcp2::*,
};
const TIME: Time = Time {
    wall: Timestamp::from_millis(1_000_000),
    mono: Monotonic::from_micros(1),
};
struct Peer {
    key: X25519Private,
    raw: Vec<u8>,
    id: RouterHash,
}
fn b64(b: &[u8]) -> String {
    let mut out = [0; 44];
    let n = base64_encode(
        b,
        &mut out,
        Limits {
            input: 32,
            output: 44,
        },
    )
    .unwrap();
    String::from_utf8(out[..n].to_vec()).unwrap()
}
impl Peer {
    // Independently frame a synthetic signed RouterInfo. IP strings are never used for I/O.
    fn new(n: u8) -> Self {
        let signer = PrivateKeys::generate(KeyRole::Router).unwrap();
        let key = X25519Private::from_bytes(&[n; 32]);
        let mut raw = signer.identity().to_bytes();
        let id = RouterHash::from_bytes(*signer.identity().ident_hash().as_bytes());
        raw.extend_from_slice(&TIME.wall.millis().to_be_bytes());
        raw.extend_from_slice(&[1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 5]);
        raw.extend_from_slice(b"NTCP2");
        let mut opts = Vec::new();
        for (k, v) in [
            ("host", "8.8.8.8"),
            ("i", b64(&[n; 16]).as_str()),
            ("port", "12345"),
            ("s", b64(key.public_key().as_bytes()).as_str()),
            ("v", "2"),
        ] {
            opts.push(k.len() as u8);
            opts.extend_from_slice(k.as_bytes());
            opts.push(b'=');
            opts.push(v.len() as u8);
            opts.extend_from_slice(v.as_bytes());
            opts.push(b';');
        }
        raw.extend_from_slice(&(opts.len() as u16).to_be_bytes());
        raw.extend_from_slice(&opts);
        raw.extend_from_slice(&[0, 0, 10, 5]);
        raw.extend_from_slice(b"netId=");
        raw.extend_from_slice(&[1, b'2', b';']);
        raw.extend_from_slice(&signer.sign(&raw));
        Self { key, raw, id }
    }
}
fn pair() -> (Session, Session) {
    let a = Peer::new(1);
    let b = Peer::new(2);
    let (alice, req) = Initiator::start(&a.key, &a.raw, &b.raw, 2, TIME, 7).unwrap();
    assert_eq!(req.len(), 71);
    let (bob, created) = Responder::accept(
        &b.key,
        &b.raw,
        &req,
        2,
        TIME,
        13,
        &mut ReplayCache::new(1).unwrap(),
    )
    .unwrap();
    assert_eq!(created.len(), 77);
    let (confirmation, sa) = alice.confirm(&created, TIME).unwrap();
    assert_eq!(confirmation.len(), 48 + 20 + a.raw.len());
    let sb = bob.finish(&confirmation, TIME).unwrap();
    assert_eq!(sa.peer(), b.id);
    assert_eq!(sb.peer(), a.id);
    (sa, sb)
}
#[test]
fn handshake_directional_keys_fragmentation_and_coalescing() {
    let (mut a, mut b) = pair();
    let block = [0, 0, 4, 0, 0, 3, 232, 254, 0, 2, 0, 0];
    let first = a.seal(&block, TIME.wall).unwrap();
    let second = a.seal(&block, TIME.wall).unwrap();
    let reverse = b.seal(&block, TIME.wall).unwrap();
    assert_ne!(first, second);
    assert_ne!(first, reverse);
    assert_eq!(first.len(), block.len() + 18);
    for &byte in &first[..first.len() - 1] {
        let r = b.receive(&[byte], TIME.wall).unwrap();
        assert_eq!(r.used, 1);
        assert!(r.plaintext.is_none());
    }
    let merged = [&first[first.len() - 1..], &second].concat();
    let r = b.receive(&merged, TIME.wall).unwrap();
    assert_eq!(r.used, 1);
    assert_eq!(&r.plaintext.unwrap()[..], block);
    assert_eq!(
        &b.receive(&merged[1..], TIME.wall)
            .unwrap()
            .plaintext
            .unwrap()[..],
        block
    );
    assert_eq!(
        &a.receive(&reverse, TIME.wall).unwrap().plaintext.unwrap()[..],
        block
    );
}

#[test]
fn authenticated_queue_handoff_and_close() {
    let (mut a, mut b) = pair();
    let policy = Policy {
        sessions: 1,
        queued_per_peer: 1,
        global_bytes_per_second: 1024,
        peer_bytes_per_second: 1024,
        burst: 1024,
        allow_ntcp2: true,
        allow_ssu2: false,
    };
    let mut m = Manager::new(
        b.peer(),
        policy,
        Budget::root(Quota::new(1024, 1, 0, 0, 0, 0), 1).unwrap(),
        TIME.mono,
    )
    .unwrap();
    let h = m.reserve(a.peer(), Mode::Ntcp2, TIME.mono).unwrap();
    m.established(h, a.peer(), TIME.mono).unwrap();
    let message = Message::new(
        Kind::Data,
        MessageId::new(42),
        Timestamp::from_millis(1008000),
        &[0, 0, 0, 1, 9],
    )
    .unwrap();
    m.enqueue(h, &message, TIME.wall).unwrap();
    let (_, frame) = m.next_frame(TIME.mono, TIME.wall).unwrap().unwrap();
    let bytes = a.seal_queued(frame, TIME.wall).unwrap();
    let body = b.receive(&bytes, TIME.wall).unwrap().plaintext.unwrap();
    assert_eq!(body[..3], [3, 0, 14]);
    let parsed = Message::parse(Format::Transport, &body[3..]).unwrap();
    assert!(matches!(parsed.decode(TIME.wall), Ok(Payload::Data(&[9]))));
    let close = b
        .seal(&[4, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1, 0], TIME.wall)
        .unwrap();
    a.receive(&close, TIME.wall).unwrap();
    assert!(a.is_closed() && b.is_closed());
    assert_eq!(a.seal(&[], TIME.wall).err(), Some(Error::Closed));
}

#[test]
fn syntax_rejection_does_not_desynchronize_but_tag_failure_is_terminal() {
    let (mut a, mut b) = pair();
    for bad in [
        &[1][..],
        &[0, 0, 1, 0],
        &[3, 0, 0],
        &[254, 0, 0, 1, 0, 0],
        &[4, 0, 0],
        &[0, 0, 4, 0, 0, 0, 1],
    ] {
        assert!(a.seal(bad, TIME.wall).is_err());
    }
    let first = a.seal(&[254, 0, 0], TIME.wall).unwrap();
    b.receive(&first, TIME.wall).unwrap();
    let mut next = a.seal(&[254, 0, 0], TIME.wall).unwrap();
    *next.last_mut().unwrap() ^= 1;
    assert_eq!(
        b.receive(&next, TIME.wall).err(),
        Some(Error::Authentication)
    );
    assert_eq!(b.receive(&first, TIME.wall).err(), Some(Error::Closed));
}

#[test]
fn exact_maximum_and_truncated_eof() {
    let (mut a, mut b) = pair();
    let mut padding = vec![0; MAX_PLAINTEXT];
    padding[0] = 254;
    padding[1..3].copy_from_slice(&((MAX_PLAINTEXT - 3) as u16).to_be_bytes());
    let bytes = a.seal(&padding, TIME.wall).unwrap();
    assert_eq!(bytes.len(), 65537);
    padding.push(0);
    assert_eq!(a.seal(&padding, TIME.wall).err(), Some(Error::Length));
    assert!(
        b.receive(&bytes[..65536], TIME.wall)
            .unwrap()
            .plaintext
            .is_none()
    );
    assert_eq!(b.finish(), Err(Error::Length));
}

#[test]
fn reject_replay_key_mismatch_wrong_network_skew_and_timeout() {
    let a = Peer::new(3);
    let b = Peer::new(4);
    assert_eq!(
        Initiator::start(&b.key, &a.raw, &b.raw, 2, TIME, 0).err(),
        Some(Error::Identity)
    );
    assert_eq!(
        Initiator::start(&a.key, &a.raw, &b.raw, 3, TIME, 0).err(),
        Some(Error::Identity)
    );
    let (alice, req) = Initiator::start(&a.key, &a.raw, &b.raw, 2, TIME, 0).unwrap();
    let mut cache = ReplayCache::new(2).unwrap();
    let accept = |req: &[u8], time, cache: &mut ReplayCache| {
        Responder::accept(&b.key, &b.raw, req, 2, time, 0, cache)
    };
    for n in [0, 1, 31, 32, 63] {
        assert_eq!(
            accept(&req[..n], TIME, &mut cache).err(),
            Some(Error::Length)
        );
    }
    let mut bad = req.clone();
    bad[63] ^= 1;
    assert_eq!(
        accept(&bad, TIME, &mut cache).err(),
        Some(Error::Authentication)
    );
    let skew = Time {
        wall: Timestamp::from_millis(1061000),
        ..TIME
    };
    assert_eq!(accept(&req, skew, &mut cache).err(), Some(Error::Time));
    let (_, created) = accept(&req, TIME, &mut cache).unwrap();
    assert_eq!(accept(&req, TIME, &mut cache).err(), Some(Error::Replay));
    let late = Time {
        mono: Monotonic::from_micros(10_000_001),
        ..TIME
    };
    assert_eq!(alice.confirm(&created, late).err(), Some(Error::Time));
}

#[test]
fn all_three_handshake_messages_are_bound() {
    let a = Peer::new(5);
    let b = Peer::new(6);
    let mut cache = ReplayCache::new(4).unwrap();
    for part in 0..4 {
        let (alice, mut req) = Initiator::start(&a.key, &a.raw, &b.raw, 2, TIME, 2).unwrap();
        if part == 0 {
            req[64] ^= 1;
        }
        let (bob, mut created) =
            Responder::accept(&b.key, &b.raw, &req, 2, TIME, 2, &mut cache).unwrap();
        if part == 1 {
            created[50] ^= 1;
        }
        if part <= 1 {
            assert_eq!(
                alice.confirm(&created, TIME).err(),
                Some(Error::Authentication)
            );
            continue;
        }
        let (mut confirm, _) = alice.confirm(&created, TIME).unwrap();
        confirm[if part == 2 { 0 } else { 48 }] ^= 1;
        assert_eq!(
            bob.finish(&confirm, TIME).err(),
            Some(Error::Authentication)
        );
    }
}

#[test]
fn post_quantum_handshake_versions_3_4_5_roundtrip_and_rejections() {
    for version in [3u8, 4u8, 5u8] {
        let a = Peer::new(1);
        let b = Peer::new(2);
        let (alice, req) =
            Initiator::start_with_version(&a.key, &a.raw, &b.raw, 2, TIME, 7, version).unwrap();
        assert_eq!(alice.version(), version);
        assert!(req.len() > 64 + 700);
        let mut cache = ReplayCache::new(2).unwrap();
        let needed = responder_request_len_with_reserved_policy_and_version(
            &b.key, &b.raw, &req, 2, TIME, version, true,
        )
        .unwrap();
        assert_eq!(needed, Some(req.len()));
        // Standard-only responder rejects PQ-marked requests.
        assert_eq!(
            Responder::accept(&b.key, &b.raw, &req, 2, TIME, 13, &mut cache).err(),
            Some(Error::Unsupported)
        );
        let (bob, created) = Responder::accept_with_reserved_policy_and_version(
            &b.key, &b.raw, &req, 2, TIME, 13, &mut cache, version, true,
        )
        .unwrap();
        assert_eq!(bob.version(), version);
        // Incremental prefix parsing returns None until the PQ frame and options arrive.
        assert_eq!(
            alice.expected_created_len(&created[..64], TIME).unwrap(),
            None
        );
        assert_eq!(
            alice
                .expected_created_len(&created[..created.len() - 20], TIME)
                .unwrap(),
            None
        );
        assert_eq!(
            alice.expected_created_len(&created, TIME).unwrap(),
            Some(created.len())
        );
        let (confirmation, sa) = alice.confirm(&created, TIME).unwrap();
        assert_eq!(confirmation.len(), 48 + 20 + a.raw.len());
        let sb = bob.finish(&confirmation, TIME).unwrap();
        assert_eq!(sa.peer(), b.id);
        assert_eq!(sb.peer(), a.id);
        let (mut sa, mut sb2) = (sa, sb);
        let block = [0, 0, 4, 0, 0, 3, 232, 254, 0, 2, 0, 0];
        let sealed = sa.seal(&block, TIME.wall).unwrap();
        assert_eq!(
            &sb2.receive(&sealed, TIME.wall).unwrap().plaintext.unwrap()[..],
            block
        );

        // Wrong configured version and tampered PQ frame fail closed.
        let (_, req2) =
            Initiator::start_with_version(&a.key, &a.raw, &b.raw, 2, TIME, 0, version).unwrap();
        let (_, req_standard) = Initiator::start(&a.key, &a.raw, &b.raw, 2, TIME, 0).unwrap();
        assert_eq!(
            Responder::accept_with_reserved_policy_and_version(
                &b.key,
                &b.raw,
                &req_standard,
                2,
                TIME,
                0,
                &mut ReplayCache::new(1).unwrap(),
                version,
                true,
            )
            .unwrap()
            .0
            .version(),
            VERSION
        );
        let other_version = if version == 3 { 4 } else { 3 };
        assert!(
            Responder::accept_with_reserved_policy_and_version(
                &b.key,
                &b.raw,
                &req2,
                2,
                TIME,
                0,
                &mut ReplayCache::new(1).unwrap(),
                other_version,
                true,
            )
            .is_err()
        );
        let mut tampered = req2;
        tampered[40] ^= 1;
        assert!(
            Responder::accept_with_reserved_policy_and_version(
                &b.key,
                &b.raw,
                &tampered,
                2,
                TIME,
                0,
                &mut ReplayCache::new(1).unwrap(),
                version,
                true,
            )
            .is_err()
        );
        assert_eq!(
            Initiator::start_with_version(&a.key, &a.raw, &b.raw, 2, TIME, 0, 6).err(),
            Some(Error::Unsupported)
        );
    }
}
