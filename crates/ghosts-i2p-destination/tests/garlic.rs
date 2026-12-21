use ghosts_i2p_core::{
    time::Timestamp,
    wire::{DestinationHash, RouterHash, TunnelId},
};
use ghosts_i2p_destination::garlic::*;
use ghosts_i2p_protocol::i2np::{self, Payload};
const NOW: Timestamp = Timestamp::from_millis(1000);
// Full Data("abc") from the independent M19 wire fixture.
const FULL: &[u8] = &[
    20, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 9, 196, 0, 7, 0xd0, 0, 0, 0, 3, 97, 98, 99,
];
const COMPACT: &[u8] = &[20, 1, 2, 3, 4, 0, 0, 0, 2, 0, 0, 0, 3, 97, 98, 99];

fn bundle(count: u8) -> Vec<u8> {
    let mut data = vec![count];
    for i in 0..count {
        data.push(0);
        data.extend_from_slice(FULL);
        data.extend_from_slice(&u32::from(i).to_be_bytes());
        data.extend_from_slice(&3000u64.to_be_bytes());
        data.extend_from_slice(&[0; 3]);
    }
    data.extend_from_slice(&[0, 0, 0, 1, 2, 3, 4]);
    data.extend_from_slice(&4000u64.to_be_bytes());
    data
}
#[test]
fn all_delivery_types_and_gateway_wire_order() {
    for (flag, expected) in [
        (0, Delivery::Local),
        (
            32,
            Delivery::Destination(DestinationHash::from_bytes([7; 32])),
        ),
        (64, Delivery::Router(RouterHash::from_bytes([7; 32]))),
        (
            96,
            Delivery::Tunnel {
                gateway: RouterHash::from_bytes([7; 32]),
                id: TunnelId::new(42),
            },
        ),
    ] {
        let mut prefix = vec![flag];
        if flag != 0 {
            prefix.extend_from_slice(&[7; 32]);
        }
        if flag == 96 {
            prefix.extend_from_slice(&42u32.to_be_bytes());
        }
        let wire = [prefix.as_slice(), COMPACT].concat();
        for n in 0..prefix.len() + 9 {
            assert!(modern(&wire[..n], NOW).is_err());
        }
        let clove = modern(&wire, NOW).unwrap();
        assert!(clove.delivery == expected);
        assert!(matches!(
            clove.message.decode(NOW),
            Ok(Payload::Data(b"abc"))
        ));
        let mut bytes = bundle(1);
        bytes.splice(1..2, prefix);
        assert!(legacy(&bytes, NOW).unwrap().cloves[0].clove.delivery == expected);
    }
}
#[test]
fn legacy_bundle_boundaries_and_no_partial_results() {
    let bytes = bundle(2);
    for n in 0..bytes.len() {
        assert!(legacy(&bytes[..n], NOW).is_err());
    }
    let parsed = legacy(&bytes, NOW).unwrap();
    assert_eq!(parsed.id, 0x01020304);
    assert_eq!(parsed.cloves[1].id, 1);
    assert_eq!(parsed.expires.millis(), 4000);
    assert_eq!(legacy(&bundle(255), NOW).unwrap().cloves.len(), 255);
    assert_eq!(legacy(&bundle(0), NOW).err(), Some(Error::Length));
    let mut extra = bytes.clone();
    extra.push(0);
    assert_eq!(legacy(&extra, NOW).err(), Some(Error::Length));
    let second = 1 + 1 + FULL.len() + 15;
    let mut repeated = bytes.clone();
    repeated[second + 1 + FULL.len()..][..4].fill(0);
    assert_eq!(legacy(&repeated, NOW).err(), Some(Error::Duplicate));
    let mut corrupt = bytes;
    corrupt[second + 1 + 15] ^= 1;
    assert_eq!(
        legacy(&corrupt, NOW).err(),
        Some(Error::Message(i2np::Error::Checksum))
    );
}
#[test]
fn independent_expiry_and_certificate_checks() {
    let valid = bundle(1);
    for offset in [2 + FULL.len() + 4, valid.len() - 8] {
        let mut bad = valid.clone();
        bad[offset..offset + 8].copy_from_slice(&181001u64.to_be_bytes());
        assert_eq!(legacy(&bad, NOW).err(), Some(Error::Time));
    }
    // A clove or bundle timestamp remains valid for the 60 s late grace.
    let mut zero = valid.clone();
    let clove_offset = 2 + FULL.len() + 4;
    zero[clove_offset..clove_offset + 8].copy_from_slice(&0u64.to_be_bytes());
    assert!(legacy(&zero, Timestamp::from_millis(60_000)).is_ok());
    assert_eq!(
        legacy(&zero, Timestamp::from_millis(60_001)).err(),
        Some(Error::Time)
    );
    for i in [valid.len() - 18, valid.len() - 15] {
        let mut bad = valid.clone();
        bad[i] = 1;
        assert_eq!(legacy(&bad, NOW).err(), Some(Error::Certificate));
    }
    assert_eq!(
        legacy(&valid, Timestamp::from_millis(62_501)).err(),
        Some(Error::Message(i2np::Error::Expired))
    );
    let compact = [&[0][..], COMPACT].concat();
    assert_eq!(
        modern(&compact, Timestamp::from_millis(62_001)).err(),
        Some(Error::Message(i2np::Error::Expired))
    );
    assert!(modern(&compact, Timestamp::from_millis(2000)).is_ok());
}
#[test]
fn unsupported_instructions_and_invalid_routes() {
    for flags in [1, 16, 128, 255] {
        assert_eq!(modern(&[flags], NOW).err(), Some(Error::Flags));
    }
    let mut bytes = vec![96];
    bytes.extend_from_slice(&[1; 32]);
    bytes.extend_from_slice(&[0; 4]);
    assert_eq!(modern(&bytes, NOW).err(), Some(Error::Address));
    bytes[1..33].fill(0);
    bytes[36] = 1;
    assert_eq!(modern(&bytes, NOW).err(), Some(Error::Address));
}

fn identified(bundle_id: u32, clove_id: u32, expires: u64) -> Vec<u8> {
    let mut data = bundle(1);
    let id = 2 + FULL.len();
    data[id..id + 4].copy_from_slice(&clove_id.to_be_bytes());
    data[id + 4..id + 12].copy_from_slice(&expires.to_be_bytes());
    let end = data.len();
    data[end - 12..end - 8].copy_from_slice(&bundle_id.to_be_bytes());
    data[end - 8..].copy_from_slice(&expires.to_be_bytes());
    data
}
#[test]
fn legacy_replays_are_session_scoped_and_atomic() {
    let mut rx = LegacyReceiver::new(4).unwrap();
    let first = identified(1, 1, 2000);
    rx.receive(&first, NOW).unwrap();
    for duplicate in [identified(1, 2, 2000), identified(2, 1, 2000)] {
        assert_eq!(rx.receive(&duplicate, NOW).err(), Some(Error::Duplicate));
    }
    let mut malformed = identified(2, 2, 2000);
    malformed.pop();
    assert!(rx.receive(&malformed, NOW).is_err());
    rx.receive(&identified(2, 2, 2000), NOW).unwrap();
    LegacyReceiver::new(2)
        .unwrap()
        .receive(&first, NOW)
        .unwrap();
}
#[test]
fn legacy_capacity_does_not_evict_and_clock_cannot_revive_ids() {
    assert_eq!(LegacyReceiver::new(4097).err(), Some(Error::Capacity));
    let mut rx = LegacyReceiver::new(2).unwrap();
    let first = identified(3, 4, 1500);
    let next = identified(5, 6, 2300);
    rx.receive(&first, NOW).unwrap();
    assert_eq!(rx.receive(&next, NOW).err(), Some(Error::Capacity));
    assert_eq!(rx.receive(&first, NOW).err(), Some(Error::Duplicate));
    rx.receive(&next, Timestamp::from_millis(1500)).unwrap();
    assert_eq!(rx.receive(&first, NOW).err(), Some(Error::Time));
}

use ghosts_i2p_core::{time::Monotonic, wire::MessageId};
use ghosts_i2p_protocol::i2np::{Kind, Message};
use tagged::{Error as TaggedError, Receiver, Sender};
use zeroize::Zeroizing;
fn sec(n: u64) -> Monotonic {
    Monotonic::from_micros(n * 1_000_000)
}
fn offer(count: usize) -> Option<tagged::Replenish> {
    Some(tagged::Replenish {
        count,
        gateway: RouterHash::from_bytes([7; 32]),
        tunnel: TunnelId::new(8),
    })
}
fn returned(rx: &mut Receiver, wire: &[u8]) -> Vec<u8> {
    rx.open(&outer(wire), NOW, sec(0), |received| {
        let clove = &received.cloves[0].clove;
        assert!(
            clove.delivery
                == Delivery::Tunnel {
                    gateway: RouterHash::from_bytes([7; 32]),
                    id: TunnelId::new(8)
                }
        );
        assert_eq!(clove.message.kind(), Kind::Garlic);
        clove.message.payload().to_vec()
    })
    .unwrap()
}
fn tagged_pair() -> (Sender, Receiver) {
    (
        Sender::new(Zeroizing::new([3; 32]), Zeroizing::new([4; 32]), sec(0)).unwrap(),
        Receiver::new(Zeroizing::new([3; 32]), Zeroizing::new([4; 32]), sec(0)).unwrap(),
    )
}
fn outer(wire: &[u8]) -> Message<'_> {
    Message::new(
        Kind::Garlic,
        MessageId::new(4),
        Timestamp::from_millis(2000),
        wire,
    )
    .unwrap()
}
#[test]
fn legacy_bundle_serializer_matches_independent_full_header() {
    for count in [1, 2, 255] {
        let plain = bundle(count);
        let parsed = legacy(&plain, NOW).unwrap();
        assert_eq!(&*encode_legacy(&parsed, NOW).unwrap(), &plain);
    }
    let plain = bundle(2);
    let mut parsed = legacy(&plain, NOW).unwrap();
    parsed.cloves[1].id = parsed.cloves[0].id;
    assert_eq!(encode_legacy(&parsed, NOW).err(), Some(Error::Duplicate));
}
#[test]
fn tagged_budget_replenishment_and_replay() {
    let (mut tx, mut rx) = tagged_pair();
    let plain = bundle(1);
    let mut b = legacy(&plain, NOW).unwrap();
    assert_eq!(
        tx.seal(&b, offer(257), usize::MAX, NOW, sec(0)),
        Err(TaggedError::Capacity)
    );
    // 55 payload + 216 receipt + 39 header + 64 tags, padded to 384.
    assert_eq!(
        tx.seal(&b, offer(2), 419, NOW, sec(0)),
        Err(TaggedError::Length)
    );
    let first = tx.seal(&b, offer(2), 420, NOW, sec(0)).unwrap();
    assert_eq!(first.len(), 420);
    assert_eq!(&first[4..36], &[4; 32]);
    let receipt = returned(&mut rx, &first);
    assert_eq!(
        rx.open(&outer(&first), NOW, sec(1), |_| panic!()),
        Err(TaggedError::Unavailable)
    );
    assert_eq!(
        tx.confirm(&outer(&first), NOW, sec(1)),
        Err(TaggedError::Unavailable)
    );
    assert_eq!(
        tx.seal(&b, None, 512, NOW, sec(1)),
        Err(TaggedError::Unavailable)
    );
    tx.confirm(&outer(&receipt), NOW, sec(2)).unwrap();
    assert_eq!(
        tx.confirm(&outer(&receipt), NOW, sec(2)),
        Err(TaggedError::Unavailable)
    );
    let repeat = tx.seal(&b, None, 512, NOW, sec(2)).unwrap();
    assert_eq!(
        rx.open(&outer(&repeat), NOW, sec(2), |_| panic!()),
        Err(TaggedError::Invalid)
    );
    b.id += 1;
    b.cloves[0].id += 1;
    let next = tx.seal(&b, None, 512, NOW, sec(2)).unwrap();
    assert_ne!(&next[4..36], &repeat[4..36]);
    rx.open(&outer(&next), NOW, sec(2), |_| ()).unwrap();
    assert_eq!(
        tx.seal(&b, None, 512, NOW, sec(2)),
        Err(TaggedError::Unavailable)
    );
}
#[test]
fn corrupted_block_spends_tag_but_cannot_install_new_tags() {
    let (mut tx, mut rx) = tagged_pair();
    let plain = bundle(1);
    let mut b = legacy(&plain, NOW).unwrap();
    let good = tx.seal(&b, offer(1), 512, NOW, sec(0)).unwrap();
    let mut bad = good.clone();
    let offset = bad.len() - 20;
    bad[offset] ^= 128;
    assert_eq!(
        rx.open(&outer(&bad), NOW, sec(0), |_| panic!()),
        Err(TaggedError::Invalid)
    );
    assert_eq!(
        rx.open(&outer(&good), NOW, sec(0), |_| panic!()),
        Err(TaggedError::Unavailable)
    );
    let receipt = returned(&mut tagged_pair().1, &good);
    tx.confirm(&outer(&receipt), NOW, sec(1)).unwrap();
    b.id += 1;
    b.cloves[0].id += 1;
    let next = tx.seal(&b, None, 512, NOW, sec(1)).unwrap();
    assert_eq!(
        rx.open(&outer(&next), NOW, sec(1), |_| panic!()),
        Err(TaggedError::Unavailable)
    );
}
#[test]
fn legacy_deadlines_are_exclusive_and_monotonic() {
    let plain = bundle(1);
    let b = legacy(&plain, NOW).unwrap();
    let (mut tx, mut rx) = tagged_pair();
    let wire = tx.seal(&b, offer(1), 512, NOW, sec(0)).unwrap();
    let receipt = returned(&mut tagged_pair().1, &wire);
    assert_eq!(
        tx.confirm(&outer(&receipt), NOW, sec(10)),
        Err(TaggedError::Unavailable)
    );
    assert_eq!(
        tx.confirm(&outer(&receipt), NOW, sec(9)),
        Err(TaggedError::Time)
    );
    assert_eq!(
        rx.open(&outer(&wire), NOW, sec(960), |_| panic!()),
        Err(TaggedError::Unavailable)
    );
    assert_eq!(rx.expire(sec(959)), Err(TaggedError::Time));
    let (mut tx, _) = tagged_pair();
    assert_eq!(
        tx.seal(&b, None, 512, NOW, sec(720)),
        Err(TaggedError::Unavailable)
    );
}
#[test]
fn modern_and_legacy_do_not_fall_back_to_each_other() {
    use ghosts_i2p_destination::ratchet::oneway::ReplyKey;
    let (mut tx, mut rx) = tagged_pair();
    let plain = bundle(1);
    let b = legacy(&plain, NOW).unwrap();
    let legacy_wire = tx.seal(&b, None, 512, NOW, sec(0)).unwrap();
    let key = || ReplyKey::new(Zeroizing::new([5; 32]), [4; 8]).unwrap();
    let mut pending = key().expect(sec(0), sec(10)).unwrap();
    assert!(
        pending
            .open(&outer(&legacy_wire), NOW, sec(1), |_| panic!())
            .is_err()
    );
    let modern = key()
        .seal(Message::parse(i2np::Format::Full, FULL).unwrap(), NOW, 512)
        .unwrap();
    assert!(rx.open(&outer(&modern), NOW, sec(1), |_| panic!()).is_err());
    rx.open(&outer(&legacy_wire), NOW, sec(1), |_| ()).unwrap();
    pending.open(&outer(&modern), NOW, sec(1), |_| ()).unwrap();
}

#[test]
fn receipts_are_single_use_and_session_bound_even_with_identical_bundle_ids() {
    let plain = bundle(1);
    let b = legacy(&plain, NOW).unwrap();
    let (mut tx, mut rx) = tagged_pair();
    let mut other = Sender::new(Zeroizing::new([6; 32]), Zeroizing::new([7; 32]), sec(0)).unwrap();
    let mut other_rx =
        Receiver::new(Zeroizing::new([6; 32]), Zeroizing::new([7; 32]), sec(0)).unwrap();
    let wire = tx.seal(&b, offer(1), 512, NOW, sec(0)).unwrap();
    let second = other.seal(&b, offer(1), 512, NOW, sec(0)).unwrap();
    let good = returned(&mut rx, &wire);
    let wrong = returned(&mut other_rx, &second);
    assert_eq!(
        tx.confirm(&outer(&wrong), NOW, sec(1)),
        Err(TaggedError::Unavailable)
    );
    for i in 0..good.len() {
        let mut bad = good.clone();
        bad[i] ^= 1;
        assert!(tx.confirm(&outer(&bad), NOW, sec(1)).is_err());
    }
    assert_eq!(tx.confirm(&outer(&good), NOW, sec(2)), Ok(b.id));
    assert_eq!(other.confirm(&outer(&wrong), NOW, sec(2)), Ok(b.id));
    assert!(tx.confirm(&outer(&good), NOW, sec(3)).is_err());
}

use ghosts_i2p_crypto::legacy_encryption::{Ciphertext, pack};
// A synthetic recovered block, not an ElGamal encryption vector.
fn recovered(_: Ciphertext<'_>) -> Option<Zeroizing<[u8; 255]>> {
    let mut data = [0; 222];
    data[..32].fill(3);
    data[32..64].fill(4);
    Some(pack(&data))
}
fn bootstrap_wire(tagged: &[u8]) -> Vec<u8> {
    // The tagged fixture's tag doubles as the synthetic bootstrap pre-IV.
    let mut raw = vec![0; 514];
    raw[256] = 2;
    raw[513] = 3;
    raw.extend_from_slice(&tagged[36..]);
    i2np::length_frame(&raw).unwrap()
}
#[test]
fn bootstrap_receipt_and_tagged_continuation() {
    let mut gate = tagged::Bootstrap::default();
    let (mut tx, _) = tagged_pair();
    let base = bundle(1);
    let mut b = legacy(&base, NOW).unwrap();
    let initial = tx.seal(&b, offer(1), 512, NOW, sec(0)).unwrap();
    let mut wire = bootstrap_wire(&initial);
    let (mut rx, receipt) = gate
        .open(&outer(&wire), NOW, sec(1), recovered, |bundle| {
            bundle.cloves[0].clove.message.payload().to_vec()
        })
        .unwrap();
    assert_eq!(
        gate.open(&outer(&wire), NOW, sec(1), |_| panic!(), |_| panic!())
            .err(),
        Some(TaggedError::Unavailable)
    );
    wire[260] = 4;
    assert_eq!(
        gate.open(&outer(&wire), NOW, sec(1), recovered, |_| panic!())
            .err(),
        Some(TaggedError::Unavailable)
    );
    tx.confirm(&outer(&receipt), NOW, sec(2)).unwrap();
    b.id += 1;
    b.cloves[0].id += 1;
    let next = tx.seal(&b, None, 512, NOW, sec(2)).unwrap();
    assert_eq!(
        rx.open(&outer(&next), NOW, sec(2), |bundle| bundle.id)
            .unwrap(),
        b.id
    );
}
#[test]
fn bootstrap_fails_closed_before_dispatch_and_retries_valid_input() {
    let mut gate = tagged::Bootstrap::default();
    let base = bundle(1);
    let b = legacy(&base, NOW).unwrap();
    let initial = tagged_pair().0.seal(&b, None, 512, NOW, sec(0)).unwrap();
    let wire = bootstrap_wire(&initial);
    for n in 4..wire.len() {
        let short = i2np::length_frame(&wire[4..n]).unwrap();
        assert!(
            gate.open(&outer(&short), NOW, sec(0), |_| panic!(), |_| panic!())
                .is_err()
        );
    }
    let mut bad = wire.clone();
    bad[4] = 1;
    assert!(
        gate.open(&outer(&bad), NOW, sec(0), |_| panic!(), |_| panic!())
            .is_err()
    );
    assert!(
        gate.open(&outer(&wire), NOW, sec(0), |_| None, |_| panic!())
            .is_err()
    );
    assert!(
        gate.open(
            &outer(&wire),
            NOW,
            sec(0),
            |c| {
                let mut data = recovered(c)?;
                data[33] ^= 1;
                Some(data)
            },
            |_| panic!()
        )
        .is_err()
    );
    let mut damaged = wire.clone();
    damaged[518] ^= 1;
    assert!(
        gate.open(&outer(&damaged), NOW, sec(0), recovered, |_| panic!())
            .is_err()
    );
    gate.open(&outer(&wire), NOW, sec(0), recovered, |_| ())
        .unwrap();
    assert_eq!(
        gate.open(
            &outer(&wire),
            Timestamp::from_millis(999),
            sec(1),
            recovered,
            |_| panic!()
        )
        .err(),
        Some(TaggedError::Time)
    );
}

// Synthetic provider boundary: capture the packed plaintext separately.
// The dummy components do not encrypt it and never become production inputs.
fn dummy_header() -> [u8; 514] {
    let mut header = [0; 514];
    header[256] = 2;
    header[513] = 3;
    header
}
#[test]
fn outbound_bootstrap_exact_budget_and_provider_failures() {
    let base = bundle(1);
    let b = legacy(&base, NOW).unwrap();
    // 4-byte length + two 257-byte components + 96-byte AES tail.
    for budget in [0, 517, 518, 613] {
        assert_eq!(
            Sender::bootstrap(&b, None, budget, NOW, sec(0), |_| panic!()).err(),
            Some(TaggedError::Length)
        );
    }
    assert_eq!(
        Sender::bootstrap(&b, None, 614, NOW, sec(0), |_| None).err(),
        Some(TaggedError::Unavailable)
    );
    let mut bad = dummy_header();
    bad[257] = 1;
    assert_eq!(
        Sender::bootstrap(&b, None, 614, NOW, sec(0), |_| Some(bad)).err(),
        Some(TaggedError::Invalid)
    );
    let (mut sender, wire) =
        Sender::bootstrap(&b, None, 614, NOW, sec(0), |_| Some(dummy_header())).unwrap();
    assert_eq!(wire.len(), 614);
    assert_eq!(&wire[..4], &610u32.to_be_bytes());
    assert_eq!(&wire[4..518], &dummy_header());
    assert_eq!(
        sender.seal(&b, None, 512, NOW, sec(1)),
        Err(TaggedError::Unavailable)
    );
}
#[test]
fn provider_handoff_installs_tags_only_after_returned_receipt() {
    let base = bundle(1);
    let mut b = legacy(&base, NOW).unwrap();
    let mut packed = Zeroizing::new([0; 255]);
    let (mut tx, wire) = Sender::bootstrap(&b, offer(1), 1024, NOW, sec(0), |block| {
        packed.copy_from_slice(block);
        Some(dummy_header())
    })
    .unwrap();
    assert_eq!(
        tx.seal(&b, None, 512, NOW, sec(0)),
        Err(TaggedError::Unavailable)
    );
    let mut gate = tagged::Bootstrap::default();
    let (mut rx, receipt) = gate
        .open(
            &outer(&wire),
            NOW,
            sec(1),
            |header| {
                assert_eq!(header.encode(), dummy_header());
                Some(packed)
            },
            |bundle| bundle.cloves[0].clove.message.payload().to_vec(),
        )
        .unwrap();
    assert_eq!(tx.confirm(&outer(&receipt), NOW, sec(1)), Ok(b.id));
    b.id += 1;
    b.cloves[0].id += 1;
    let next = tx.seal(&b, None, 512, NOW, sec(2)).unwrap();
    assert_eq!(
        rx.open(&outer(&next), NOW, sec(2), |bundle| bundle.id),
        Ok(b.id)
    );
}
#[test]
fn bootstrap_rejects_swapped_recovery_before_admission() {
    let base = bundle(1);
    let b = legacy(&base, NOW).unwrap();
    let mut packed = Zeroizing::new([0; 255]);
    let (_, wire) = Sender::bootstrap(&b, None, 614, NOW, sec(0), |block| {
        packed.copy_from_slice(block);
        Some(dummy_header())
    })
    .unwrap();
    let mut gate = tagged::Bootstrap::default();
    assert!(
        gate.open(&outer(&wire), NOW, sec(0), recovered, |_| panic!())
            .is_err()
    );
    gate.open(&outer(&wire), NOW, sec(0), |_| Some(packed), |_| ())
        .unwrap();
}

#[test]
fn builtin_elgamal_and_ecies_p256_bootstrap_receipt_and_continuation() {
    // ElGamal bootstrap.
    {
        let mut gate = tagged::Bootstrap::default();
        let base = bundle(1);
        let mut b = legacy(&base, NOW).unwrap();
        let (private, public) = ghosts_i2p_crypto::legacy_encryption::generate_keypair().unwrap();
        let (mut tx, wire) =
            Sender::bootstrap_elgamal(&b, offer(1), 1024, NOW, sec(0), &public).unwrap();
        let (mut rx, receipt) = gate
            .open_elgamal(&outer(&wire), NOW, sec(1), &private, |bundle| {
                bundle.cloves[0].clove.message.payload().to_vec()
            })
            .unwrap();
        assert!(
            gate.open_elgamal(&outer(&wire), NOW, sec(1), &private, |_| panic!())
                .is_err()
        );
        tx.confirm(&outer(&receipt), NOW, sec(2)).unwrap();
        b.id += 1;
        b.cloves[0].id += 1;
        let next = tx.seal(&b, None, 512, NOW, sec(2)).unwrap();
        assert_eq!(rx.open(&outer(&next), NOW, sec(2), |b| b.id).unwrap(), b.id);

        let precomputation = ghosts_i2p_crypto::legacy_encryption::Precomputation::new();
        let precomputed_bytes = bundle(1);
        let precomputed_bundle = legacy(&precomputed_bytes, NOW).unwrap();
        let (mut precomputed_tx, precomputed_wire) = Sender::bootstrap_elgamal_precomputed(
            &precomputed_bundle,
            offer(1),
            1024,
            NOW,
            sec(0),
            &public,
            &precomputation,
        )
        .unwrap();
        let mut precomputed_gate = tagged::Bootstrap::default();
        let (_precomputed_rx, precomputed_receipt) = precomputed_gate
            .open_elgamal(&outer(&precomputed_wire), NOW, sec(1), &private, |bundle| {
                bundle.cloves[0].clove.message.payload().to_vec()
            })
            .unwrap();
        assert_eq!(
            precomputed_tx
                .confirm(&outer(&precomputed_receipt), NOW, sec(2))
                .unwrap(),
            precomputed_bundle.id
        );
    }
    // ECIES-P256 bootstrap.
    {
        let mut gate = tagged::Bootstrap::default();
        let base = bundle(1);
        let mut b = legacy(&base, NOW).unwrap();
        let (private, public) = ghosts_i2p_crypto::ecies_p256::generate_keypair().unwrap();
        let (mut tx, wire) =
            Sender::bootstrap_ecies_p256(&b, offer(1), 1024, NOW, sec(0), &public).unwrap();
        let (mut rx, receipt) = gate
            .open_ecies_p256(&outer(&wire), NOW, sec(1), &private[..], |bundle| {
                bundle.cloves[0].clove.message.payload().to_vec()
            })
            .unwrap();
        assert!(
            gate.open_ecies_p256(&outer(&wire), NOW, sec(1), &private[..], |_| panic!())
                .is_err()
        );
        tx.confirm(&outer(&receipt), NOW, sec(2)).unwrap();
        b.id += 1;
        b.cloves[0].id += 1;
        let next = tx.seal(&b, None, 512, NOW, sec(2)).unwrap();
        assert_eq!(rx.open(&outer(&next), NOW, sec(2), |b| b.id).unwrap(), b.id);
    }
}
