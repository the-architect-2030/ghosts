//! Source-derived checks, not captured Java output. See docs/M37.md.
//! Synthetic public data. Bypass production HKDF, nonce, clove and ratchet
//! helpers when calculating expectations.
use super::{Chain, Existing, Role};
use crate::{
    garlic::{Clove, Delivery},
    receipts::{Response, SessionId},
};
use ghosts_i2p_core::{
    time::{Monotonic, Timestamp},
    wire::MessageId,
};
use ghosts_i2p_crypto::symmetric::{
    chacha::aead_encrypt,
    mac::{hmac_sha256, hmac_sha256_parts},
};
use ghosts_i2p_protocol::i2np::{Kind, Message, Payload};
use zeroize::Zeroizing;

type Bytes = [u8; 32];
fn calculate(salt: &Bytes, data: &[u8], info: &[u8]) -> (Bytes, Bytes) {
    let prk = hmac_sha256(salt, data);
    let first = hmac_sha256_parts(&prk, &[info, &[1]]);
    let second = hmac_sha256_parts(&prk, &[&first, info, &[2]]);
    (first, second)
}

fn steps(root: Bytes, data: Bytes) -> impl Iterator<Item = ([u8; 8], Bytes)> {
    let (_, ck) = calculate(&root, &data, b"KDFDHRatchetStep");
    let (seed, mut keys) = calculate(&ck, &[], b"TagAndKeyGenKeys");
    let (mut tags, constant) = calculate(&seed, &[], b"STInitialization");
    std::iter::from_fn(move || {
        let (next, tag) = calculate(&tags, &constant, b"SessionTagKeyGen");
        tags = next;
        let (next, key) = calculate(&keys, &[], b"SymmetricRatchet");
        keys = next;
        Some((tag[..8].try_into().unwrap(), key))
    })
}

#[test]
fn java_tagset_main_twenty_steps() {
    let mut actual = Chain::new(&Zeroizing::new([0; 32]), Zeroizing::new([0; 32]));
    for (i, (tag, key)) in steps([0; 32], [0; 32]).take(20).enumerate() {
        let (got, step) = actual.take().unwrap();
        assert_eq!(step.index as usize, i);
        assert_eq!(got, tag, "tag {i}");
        assert_eq!(*step.key, key, "key {i}");
    }
}

const WALL: Timestamp = Timestamp::from_millis(100_000);
const END: Timestamp = Timestamp::from_millis(105_000);
const T: Monotonic = Monotonic::from_micros(0);
const ROOT: Bytes = [0x59; 32];
// GarlicBlock: local, Data, message ID 3, expires at 105 seconds, "abc".
const CLOVE: &[u8] = &[
    11, 0, 17, 0, 20, 0, 0, 0, 3, 0, 0, 0, 105, 0, 0, 0, 3, 97, 98, 99,
];
const ASK: &[u8] = &[9, 0, 1, 0];

fn frame(seed: Bytes, index: u16, plain: &[u8]) -> Vec<u8> {
    let (tag, key) = steps(ROOT, seed).nth(usize::from(index)).unwrap();
    let mut nonce = [0; 12];
    nonce[4..6].copy_from_slice(&index.to_le_bytes());
    let cipher = aead_encrypt(&key, &nonce, &tag, plain).unwrap();
    let len = (8 + cipher.len()) as u32;
    [&len.to_be_bytes()[..], &tag, &cipher].concat()
}

#[test]
fn java_clove_then_request_and_encrypted_ack_in_both_directions() {
    let (ab, ba) = calculate(&ROOT, &[], &[]);
    for (role, incoming, outgoing) in [(Role::Responder, ab, ba), (Role::Initiator, ba, ab)] {
        let mut session = Existing::new(Zeroizing::new(ROOT), role, SessionId::MIN, T).unwrap();
        // Out-of-order delivery, Java ordering first and i2pd ordering second.
        for (n, (index, plain)) in [(2, [CLOVE, ASK].concat()), (0, [ASK, CLOVE].concat())]
            .into_iter()
            .enumerate()
        {
            let wire = frame(incoming, index, &plain);
            let outer = Message::new(Kind::Garlic, MessageId::new(9), END, &wire).unwrap();
            session
                .open(&outer, WALL, T, |received| {
                    assert_eq!(received.response, Response::Queued);
                    let [clove] = received.payload.cloves.as_slice() else {
                        panic!("one clove expected")
                    };
                    assert!(matches!(clove.delivery, Delivery::Local));
                    assert_eq!(clove.message.id(), MessageId::new(3));
                    assert_eq!(clove.message.expires(), END);
                    assert!(matches!(
                        clove.message.decode(WALL),
                        Ok(Payload::Data(b"abc"))
                    ));
                })
                .unwrap();
            let ack = session.seal(&[], false, 35, WALL, T).unwrap();
            let expected = frame(outgoing, n as u16, &[8, 0, 4, 0, 0, 0, index as u8]);
            assert_eq!(ack.bytes(), expected);
            ack.commit();
            assert!(session.open(&outer, WALL, T, |_| panic!()).is_err());
        }
    }
}

#[test]
fn outbound_clove_matches_pinned_order_across_nonce_byte_boundary() {
    let (ab, _) = calculate(&ROOT, &[], &[]);
    let mut session =
        Existing::new(Zeroizing::new(ROOT), Role::Initiator, SessionId::MIN, T).unwrap();
    for i in 0..=256 {
        let clove = Clove {
            delivery: Delivery::Local,
            message: Message::new(Kind::Data, MessageId::new(3), END, b"\0\0\0\x03abc").unwrap(),
        };
        let out = session.seal(&[clove], i == 256, 52, WALL, T).unwrap();
        if i == 255 {
            assert_eq!(out.bytes(), frame(ab, i, CLOVE));
        }
        if i == 256 {
            assert_eq!(out.bytes(), frame(ab, i, &[ASK, CLOVE].concat()));
        }
        out.commit();
    }
}
