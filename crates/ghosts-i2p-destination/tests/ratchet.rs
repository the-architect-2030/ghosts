use ghosts_i2p_core::time::Timestamp;
use ghosts_i2p_destination::{garlic, ratchet::*};
use ghosts_i2p_protocol::i2np::Payload as Inner;
const NOW: Timestamp = Timestamp::from_millis(100_000);
// Local compact I2NP Data("abc"), expires at second 105.
const CLOVE: &[u8] = &[
    11, 0, 17, 0, 20, 1, 2, 3, 4, 0, 0, 0, 105, 0, 0, 0, 3, 97, 98, 99,
];
const ASK: &[u8] = &[9, 0, 1, 0];
const PAD: &[u8] = &[254, 0, 2, 42, 43];

#[test]
fn literal_blocks_preserve_clove_boundaries() {
    let ack = [8, 0, 8, 1, 2, 3, 4, 0, 0, 0, 1];
    let time = [0, 0, 4, 0, 0, 0, 100];
    let bytes = [&time[..], ASK, CLOVE, &ack, PAD].concat();
    let p = parse(&bytes, NOW).unwrap();
    assert_eq!(p.datetime, Some(100));
    assert!(p.ack_requested);
    assert_eq!(p.acknowledgements.len(), 2);
    assert_eq!(p.acknowledgements[0].tagset, 258);
    assert_eq!(p.acknowledgements[0].index, 772);
    assert_eq!(p.cloves.len(), 1);
    assert!(matches!(
        p.cloves[0].message.decode(NOW),
        Ok(Inner::Data(b"abc"))
    ));
}
#[test]
fn truncations_bad_suffixes_duplicates_and_order() {
    for end in 0..CLOVE.len() {
        assert!(parse(&CLOVE[..end], NOW).is_err());
    }
    for tail in [
        &[1][..],
        &[11, 0],
        &[8, 0, 5, 0, 0, 0, 0, 0],
        &[8, 0, 0],
        &[9, 0, 1, 1],
        &[7, 0, 3, 1, 0, 1],
        &[9, 255, 255],
        &[42, 0, 0],
    ] {
        assert!(parse(&[CLOVE, tail].concat(), NOW).is_err());
    }
    for item in [CLOVE, ASK, &[8, 0, 4, 0, 1, 0, 2]] {
        assert_eq!(
            parse(&[item, item].concat(), NOW).err(),
            Some(Error::Duplicate)
        );
    }
    assert_eq!(parse(&[PAD, CLOVE].concat(), NOW).err(), Some(Error::Order));
    assert_eq!(
        parse(&[ASK, &[0, 0, 4, 0, 0, 0, 100]].concat(), NOW).err(),
        Some(Error::Order)
    );
    assert_eq!(parse(&[0, 0, 4, 0, 0, 0, 39], NOW).err(), Some(Error::Time));
    assert!(parse(&[0, 0, 4, 0, 0, 0, 40], NOW).is_ok());
    assert!(parse(CLOVE, Timestamp::from_millis(165_000)).is_ok());
    assert!(matches!(
        parse(CLOVE, Timestamp::from_millis(165_001)),
        Err(Error::Garlic(garlic::Error::Message(_)))
    ));
}
#[test]
fn directional_announcements_are_exact_and_unique() {
    let reverse = [7, 0, 3, 2, 0, 9];
    let forward = [&[7, 0, 35, 5, 0, 10][..], &[3; 32]].concat();
    let bytes = [&reverse[..], &forward].concat();
    let p = parse(&bytes, NOW).unwrap();
    assert_eq!(p.reverse.unwrap().id, 9);
    let key = p.forward.unwrap();
    assert!(key.request_reverse);
    assert_eq!(key.public, Some(&[3; 32]));
    assert_eq!(parse(&reverse.repeat(2), NOW).err(), Some(Error::Duplicate));
    for flags in [6, 8, 128] {
        assert_eq!(
            parse(&[7, 0, 3, flags, 0, 0], NOW).err(),
            Some(Error::Flags)
        );
    }
}
#[test]
fn independent_block_and_ack_limits() {
    let mut blocks = Vec::new();
    for i in 0..=255u8 {
        blocks.extend_from_slice(&[8, 0, 4, 0, 1, 0, i]);
    }
    assert_eq!(parse(&blocks, NOW).unwrap().acknowledgements.len(), 256);
    blocks.extend_from_slice(PAD);
    assert_eq!(parse(&blocks, NOW).err(), Some(Error::Limit));
    let mut many = vec![8, 4, 4];
    for i in 0..257u32 {
        many.extend_from_slice(&i.to_be_bytes());
    }
    assert_eq!(parse(&many, NOW).err(), Some(Error::Limit));
}
#[test]
fn authenticated_positions_are_single_use_even_on_parse_error() {
    let mut rx = Receiver::new(7);
    let pos = |index| Position { tagset: 7, index };
    assert_eq!(
        rx.receive(
            Position {
                tagset: 8,
                index: 0
            },
            ASK,
            NOW
        )
        .err(),
        Some(Error::WrongTagset)
    );
    assert_eq!(rx.receive(pos(8192), ASK, NOW).err(), Some(Error::Limit));
    for n in [8191, 64, 0, 63] {
        rx.receive(pos(n), ASK, NOW).unwrap();
        assert_eq!(rx.receive(pos(n), CLOVE, NOW).err(), Some(Error::Duplicate));
    }
    assert_eq!(rx.receive(pos(1), &[11], NOW).err(), Some(Error::Length));
    assert_eq!(rx.receive(pos(1), CLOVE, NOW).err(), Some(Error::Duplicate));
}

#[test]
fn termination_block_is_exposed_and_other_controls_fail_closed() {
    assert!(
        !parse(
            &[
                11, 0, 17, 0, 20, 1, 2, 3, 4, 0, 0, 0, 105, 0, 0, 0, 3, 97, 98, 99
            ],
            NOW
        )
        .unwrap()
        .termination
    );
    let payload = parse(&[4, 0, 0], NOW).unwrap();
    assert!(payload.termination);
    assert!(payload.cloves.is_empty());
    let payload = parse(&[4, 0, 2, 1, 2, 254, 0, 0], NOW).unwrap();
    assert!(payload.termination);
    for kind in [1u8, 5] {
        assert_eq!(parse(&[kind, 0, 0], NOW).err(), Some(Error::Unsupported));
    }
}
