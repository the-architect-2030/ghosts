use ghosts_i2p_core::{
    encoding::{Limits, base64_encode},
    time::Timestamp,
    wire::RouterHash,
};
use ghosts_i2p_crypto::modern::x25519::X25519Private;
use ghosts_i2p_protocol::identity::{KeyRole, PrivateKeys};
use ghosts_i2p_transport::ssu2::{
    handshake::*,
    packet::{Error, Role},
};

const NOW: Timestamp = Timestamp::from_millis(1_000_000);
const NETWORK: u8 = 2;

struct Peer {
    key: X25519Private,
    raw: Vec<u8>,
    id: RouterHash,
}

fn b64(bytes: &[u8]) -> String {
    let mut out = [0u8; 44];
    let n = base64_encode(
        bytes,
        &mut out,
        Limits {
            input: 32,
            output: 44,
        },
    )
    .unwrap();
    String::from_utf8(out[..n].to_vec()).unwrap()
}

fn peer(static_key: X25519Private, intro: [u8; 32], host: &str, port: u16) -> Peer {
    let signer = PrivateKeys::generate(KeyRole::Router).unwrap();
    let mut raw = signer.identity().to_bytes();
    raw.extend_from_slice(&NOW.millis().to_be_bytes());
    raw.extend_from_slice(&[1, 3, 0, 0, 0, 0, 0, 0, 0, 0, 4]);
    raw.extend_from_slice(b"SSU2");
    let mut opts = Vec::new();
    let static_text = b64(static_key.public_key().as_bytes());
    let intro_text = b64(&intro);
    let port_text = port.to_string();
    for (key, value) in [
        ("host", host),
        ("i", intro_text.as_str()),
        ("port", port_text.as_str()),
        ("s", static_text.as_str()),
        ("v", "2"),
    ] {
        opts.push(key.len() as u8);
        opts.extend_from_slice(key.as_bytes());
        opts.push(b'=');
        opts.push(value.len() as u8);
        opts.extend_from_slice(value.as_bytes());
        opts.push(b';');
    }
    raw.extend_from_slice(&(opts.len() as u16).to_be_bytes());
    raw.extend_from_slice(&opts);
    raw.push(0); // no peers
    raw.extend_from_slice(&10u16.to_be_bytes());
    raw.push(5);
    raw.extend_from_slice(b"netId=");
    raw.extend_from_slice(&[1, b'2', b';']);
    raw.extend_from_slice(&signer.sign(&raw));
    let id = RouterHash::from_bytes(*signer.identity().ident_hash().as_bytes());
    Peer {
        key: static_key,
        raw,
        id,
    }
}

fn peers() -> (Peer, Peer) {
    let alice = peer(
        X25519Private::from_bytes(&[1; 32]),
        [0xa1; 32],
        "8.8.8.8",
        12345,
    );
    let bob = peer(
        X25519Private::from_bytes(&[2; 32]),
        [0xb2; 32],
        "8.8.4.4",
        12346,
    );
    (alice, bob)
}

fn created_options() -> ResponderOptions {
    let mut options = ResponderOptions::new([0x11; 8]);
    options.address = Some("8.8.8.8:12345".parse().unwrap());
    options.relay_tag = Some(42);
    options.new_token = Some((1234, [9; 8]));
    options.padding = 5;
    options
}

fn finish_handshake(a: &Peer, b: &Peer) -> (Vec<u8>, Established, Responder, Vec<u8>) {
    let (mut initiator, request) =
        Initiator::start(&a.key, &a.raw, &b.raw, NETWORK, NOW, [0x11; 8], 7).unwrap();
    let options = created_options();
    let (responder, created) =
        match Responder::accept(&b.key, &b.raw, &request, NETWORK, NOW, &options).unwrap() {
            ResponderReply::Created(responder, packet) => (*responder, packet),
            ResponderReply::Retry(_) => panic!("unexpected retry"),
        };
    let (confirmed, established) = match initiator.open_reply(&created, NOW).unwrap() {
        InitiatorReply::Confirmed {
            packet,
            established,
        } => (packet, established),
        InitiatorReply::Retry(_) => panic!("unexpected retry"),
    };
    (confirmed, established, responder, created)
}

#[test]
fn token_retry_full_handshake_and_data_phase() {
    let (a, b) = peers();
    let (mut initiator, request) =
        Initiator::start(&a.key, &a.raw, &b.raw, NETWORK, NOW, [0; 8], 7).unwrap();
    assert_eq!(request.len(), 97);
    let options = created_options();
    let retry = match Responder::accept(&b.key, &b.raw, &request, NETWORK, NOW, &options).unwrap() {
        ResponderReply::Retry(packet) => packet,
        ResponderReply::Created(..) => panic!("token zero must retry"),
    };
    let request = match initiator.open_reply(&retry, NOW).unwrap() {
        InitiatorReply::Retry(packet) => packet,
        InitiatorReply::Confirmed { .. } => panic!("unexpected confirmed"),
    };
    let (responder, created) =
        match Responder::accept(&b.key, &b.raw, &request, NETWORK, NOW, &options).unwrap() {
            ResponderReply::Created(responder, packet) => (responder, packet),
            ResponderReply::Retry(_) => panic!("token must match after retry"),
        };
    // DateTime 7 + address 9 + relay tag 7 + new token 15 + padding 8.
    assert_eq!(created.len(), 16 + 48 + 46 + 16);
    let (confirmed, established_a) = match initiator.open_reply(&created, NOW).unwrap() {
        InitiatorReply::Confirmed {
            packet,
            established,
        } => (packet, established),
        InitiatorReply::Retry(_) => panic!("unexpected retry"),
    };
    let established_b = responder.finish(&confirmed, NOW).unwrap();
    assert_eq!(established_a.role, Role::Initiator);
    assert_eq!(established_b.role, Role::Responder);
    assert_eq!(established_a.remote_id(), b.id);
    assert_eq!(established_b.remote_id(), a.id);
    let (mut a_send, mut a_recv) = established_a.data_phase();
    let (mut b_send, mut b_recv) = established_b.data_phase();
    let a_packet = a_send.seal(&[1; 12], false).unwrap();
    let opened = b_recv.open(&a_packet).unwrap();
    assert_eq!(opened.header.number, 1);
    assert_eq!(&opened.body[..], &[1; 12]);
    assert_eq!(b_recv.open(&a_packet).err(), Some(Error::Replay));
    let b_packet = b_send.seal(&[2; 12], true).unwrap();
    let opened = a_recv.open(&b_packet).unwrap();
    assert_eq!(opened.header.number, 0);
    assert!(opened.header.immediate_ack);
    assert_eq!(&opened.body[..], &[2; 12]);
}

#[test]
fn handshake_rejects_bad_bindings_tokens_and_time() {
    let (a, b) = peers();
    assert_eq!(
        Initiator::start(&a.key, &a.raw, &b.raw, 3, NOW, [0; 8], 0).err(),
        Some(Error::Identity)
    );
    let wrong_key = X25519Private::from_bytes(&[9; 32]);
    assert_eq!(
        Initiator::start(&wrong_key, &a.raw, &b.raw, NETWORK, NOW, [0; 8], 0).err(),
        Some(Error::Identity)
    );
    let (mut initiator, request) =
        Initiator::start(&a.key, &a.raw, &b.raw, NETWORK, NOW, [0x11; 8], 0).unwrap();
    let options = created_options();
    // 61 seconds of wall-clock skew fails the DateTime block check.
    assert_eq!(
        Responder::accept(
            &b.key,
            &b.raw,
            &request,
            NETWORK,
            Timestamp::from_millis(NOW.millis() + 61_000),
            &options,
        )
        .err(),
        Some(Error::Clock)
    );
    for end in [0, 15, 16, 63, 64, request.len() - 1] {
        assert!(
            Responder::accept(&b.key, &b.raw, &request[..end], NETWORK, NOW, &options).is_err()
        );
    }
    let mut zero_options = created_options();
    zero_options.token = [0; 8];
    assert_eq!(
        Responder::accept(&b.key, &b.raw, &request, NETWORK, NOW, &zero_options).err(),
        Some(Error::Token)
    );
    // Created messages are bound to the initiator's connections and cannot be
    // replayed after the state advanced.
    let (responder, created) =
        match Responder::accept(&b.key, &b.raw, &request, NETWORK, NOW, &options).unwrap() {
            ResponderReply::Created(responder, packet) => (responder, packet),
            ResponderReply::Retry(_) => panic!(),
        };
    let (confirmed, _established) = match initiator.open_reply(&created, NOW).unwrap() {
        InitiatorReply::Confirmed {
            packet,
            established,
        } => (packet, established),
        InitiatorReply::Retry(_) => panic!(),
    };
    assert!(initiator.open_reply(&created, NOW).is_err());
    // Truncated and oversized messages fail before state changes.
    assert!(responder.finish(&confirmed[..82], NOW).is_err());
    let mut huge = confirmed.clone();
    huge.resize(1501, 0);
    let responder = {
        let (mut initiator, request) =
            Initiator::start(&a.key, &a.raw, &b.raw, NETWORK, NOW, [0x11; 8], 0).unwrap();
        let (responder, created) =
            match Responder::accept(&b.key, &b.raw, &request, NETWORK, NOW, &options).unwrap() {
                ResponderReply::Created(responder, packet) => (responder, packet),
                ResponderReply::Retry(_) => panic!(),
            };
        let _ = initiator.open_reply(&created, NOW).unwrap();
        responder
    };
    assert_eq!(responder.finish(&huge, NOW).err(), Some(Error::Length));
}

#[test]
fn tampering_created_and_confirmed_fails_authentication() {
    let (a, b) = peers();
    let (first_confirmed, _, _, _) = finish_handshake(&a, &b);
    for index in [
        0,
        8,
        12,
        13,
        14,
        16,
        24,
        63,
        64,
        80,
        first_confirmed.len() - 1,
    ] {
        let (confirmed, _, responder, _) = finish_handshake(&a, &b);
        let mut bad = confirmed.clone();
        bad[index] ^= 1;
        assert!(
            responder.finish(&bad, NOW).is_err(),
            "confirmed byte {index} accepted"
        );
    }
    let options = created_options();
    let (_, sample_created) = {
        let (_initiator, request) =
            Initiator::start(&a.key, &a.raw, &b.raw, NETWORK, NOW, [0x11; 8], 7).unwrap();
        match Responder::accept(&b.key, &b.raw, &request, NETWORK, NOW, &options).unwrap() {
            ResponderReply::Created(responder, packet) => (responder, packet),
            ResponderReply::Retry(_) => panic!(),
        }
    };
    for index in [
        0,
        8,
        12,
        13,
        14,
        16,
        24,
        32,
        63,
        64,
        sample_created.len() - 1,
    ] {
        let (mut initiator, request) =
            Initiator::start(&a.key, &a.raw, &b.raw, NETWORK, NOW, [0x11; 8], 7).unwrap();
        let (_, created) =
            match Responder::accept(&b.key, &b.raw, &request, NETWORK, NOW, &options).unwrap() {
                ResponderReply::Created(responder, packet) => (responder, packet),
                ResponderReply::Retry(_) => panic!(),
            };
        let mut bad = created.clone();
        bad[index] ^= 1;
        assert!(
            initiator.open_reply(&bad, NOW).is_err(),
            "created byte {index} accepted"
        );
    }
}

#[test]
fn handshake_reports_authenticated_remote_datetime() {
    let (a, b) = peers();
    let remote_now = Timestamp::from_millis(NOW.millis() + 20_000);
    let (mut initiator, request) =
        Initiator::start(&a.key, &a.raw, &b.raw, NETWORK, NOW, [0x11; 8], 0).unwrap();
    let options = ResponderOptions::new([0x11; 8]);
    let (responder, created) =
        match Responder::accept(&b.key, &b.raw, &request, NETWORK, remote_now, &options).unwrap() {
            ResponderReply::Created(responder, packet) => (*responder, packet),
            ResponderReply::Retry(_) => panic!("unexpected retry"),
        };
    let (confirmed, established) = match initiator.open_reply(&created, NOW).unwrap() {
        InitiatorReply::Confirmed {
            packet,
            established,
        } => (packet, established),
        InitiatorReply::Retry(_) => panic!("unexpected retry"),
    };
    assert_eq!(
        established.remote_datetime,
        Some(u32::try_from(remote_now.seconds()).unwrap())
    );
    let responder_established = responder.finish(&confirmed, remote_now).unwrap();
    assert_eq!(responder_established.remote_datetime, None);
}

#[test]
fn post_quantum_version_3_and_4_full_handshakes_and_rejections() {
    for version in [3u8, 4u8] {
        let (a, b) = peers();
        let (mut initiator, request) = Initiator::start_with_version(
            &a.key, &a.raw, &b.raw, NETWORK, NOW, [0u8; 8], 3, version,
        )
        .unwrap();
        let options = created_options().with_version(4).unwrap();
        assert_eq!(options.version, 4);
        let retry =
            match Responder::accept(&b.key, &b.raw, &request, NETWORK, NOW, &options).unwrap() {
                ResponderReply::Retry(packet) => packet,
                ResponderReply::Created(..) => panic!("zero token must retry"),
            };
        let request = match initiator.open_reply(&retry, NOW).unwrap() {
            InitiatorReply::Retry(packet) => packet,
            InitiatorReply::Confirmed { .. } => panic!("unexpected confirmed"),
        };
        let (responder, created) =
            match Responder::accept(&b.key, &b.raw, &request, NETWORK, NOW, &options).unwrap() {
                ResponderReply::Created(responder, packet) => (responder, packet),
                ResponderReply::Retry(_) => panic!("token must match"),
            };
        assert_eq!(responder.version(), version);
        let (confirmed, established_a) = match initiator.open_reply(&created, NOW).unwrap() {
            InitiatorReply::Confirmed {
                packet,
                established,
            } => (packet, established),
            InitiatorReply::Retry(_) => panic!("unexpected retry"),
        };
        let established_b = responder.finish(&confirmed, NOW).unwrap();
        assert_eq!(established_a.remote_id(), b.id);
        assert_eq!(established_b.remote_id(), a.id);
        let (mut sender, _) = established_a.data_phase();
        let (_, mut receiver) = established_b.data_phase();
        let packet = sender.seal(&[0x55; 12], false).unwrap();
        assert_eq!(&receiver.open(&packet).unwrap().body[..], &[0x55; 12]);

        let (_, pq_request) = Initiator::start_with_version(
            &a.key, &a.raw, &b.raw, NETWORK, NOW, [0x11; 8], 0, version,
        )
        .unwrap();
        let std_options = ResponderOptions::new([0x11; 8]);
        assert_eq!(
            Responder::accept(&b.key, &b.raw, &pq_request, NETWORK, NOW, &std_options).err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            Initiator::start_with_version(&a.key, &a.raw, &b.raw, NETWORK, NOW, [0x11; 8], 0, 5)
                .err(),
            Some(Error::Unsupported)
        );
        assert_eq!(
            ResponderOptions::new([0x11; 8]).with_version(5).err(),
            Some(Error::Unsupported)
        );

        let (_, full_request) = Initiator::start_with_version(
            &a.key, &a.raw, &b.raw, NETWORK, NOW, [0x11; 8], 0, version,
        )
        .unwrap();
        for cut in [64usize, 100, full_request.len() - 1] {
            assert!(
                Responder::accept(&b.key, &b.raw, &full_request[..cut], NETWORK, NOW, &options)
                    .is_err()
            );
        }
        let last = full_request.len() - 1;
        let mut tampered = full_request;
        tampered[last] ^= 1;
        assert!(Responder::accept(&b.key, &b.raw, &tampered, NETWORK, NOW, &options).is_err());
    }
}
