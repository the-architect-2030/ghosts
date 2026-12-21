use super::endpoint::Endpoint;
use super::*;
use ghosts_i2p_core::time::Timestamp;
fn wall() -> Timestamp {
    Timestamp::from_millis(10_000)
}
fn now(s: u64) -> Monotonic {
    Monotonic::from_micros(s * 1_000_000)
}
fn make(body: &[u8]) -> Message<'_> {
    Message::new(
        ghosts_i2p_protocol::i2np::Kind::Data,
        MessageId::new(9),
        Timestamp::from_millis(60_000),
        body,
    )
    .unwrap()
}
fn fragment(cell: &Packed) -> Fragment<'_> {
    unpack(cell.cell()).unwrap().remove(0)
}
#[test]
fn exact_fit_and_fragment_boundaries() {
    for (dest, overhead) in [
        (Delivery::Local, 3),
        (Delivery::Router(RouterHash::from_bytes([7; 32])), 35),
        (
            Delivery::Tunnel(Target {
                router: RouterHash::from_bytes([8; 32]),
                tunnel: TunnelId::new(1),
            }),
            39,
        ),
    ] {
        for extra in [0, 1] {
            let bytes = vec![0; SPACE - overhead - 16 + extra];
            let cells = pack(dest, &make(&bytes)).unwrap();
            assert_eq!(cells.len(), 1 + extra);
            assert_eq!(cells[0].cell()[20], 0);
            assert!(fragment(&cells[0]).delivery == Some(dest));
            let mut ep = Endpoint::new(1, 1024).unwrap();
            let mut got = None;
            for cell in &cells {
                got = ep.push(fragment(cell), now(1), wall()).unwrap();
            }
            assert_eq!(got.unwrap().message().payload(), bytes);
            assert_eq!(
                ep.push(fragment(&cells[0]), now(2), wall()).err(),
                Some(Error::Replay)
            );
        }
    }
}
#[test]
fn invalid_instructions_checksums_and_truncations() {
    let valid = [0x83, 0, 0, 0, 9, 0, 2, 1, 2];
    for end in 1..valid.len() {
        assert!(parse(&valid[..end]).is_err());
    }
    for bad in [
        &[0x60, 0, 1, 0][..],
        &[1, 0, 1, 0],
        &[0x81, 0, 0, 0, 9, 0, 1, 1],
        &[0, 0, 0],
        &[0, 0, 1, 1, 0],
    ] {
        assert!(unpack(wrap(bad).unwrap().cell()).is_err());
    }
    let packed = wrap(&valid).unwrap();
    for i in [0, 15, 16, 19, 1023] {
        let mut cell = *packed.cell();
        cell[i] ^= 1;
        assert_eq!(unpack(&cell).err(), Some(Error::Checksum));
    }
    assert_eq!(unpack(&[1; 1024]).err(), Some(Error::Length));
    assert_eq!(parse(&[0, 0, 1, 1, 0, 0, 1, 2]).unwrap().len(), 2);
}
#[test]
fn duplicate_conflict_timeout_and_budget() {
    let cells = pack(Delivery::Local, &make(&[1; 1100])).unwrap();
    let mut ep = Endpoint::new(1, 996).unwrap();
    ep.push(fragment(&cells[0]), now(0), wall()).unwrap();
    assert_eq!(ep.buffered(), 996);
    ep.push(fragment(&cells[0]), now(29), wall()).unwrap();
    let other = pack(Delivery::Local, &make(&[2; 1100])).unwrap();
    assert_eq!(
        ep.push(fragment(&other[0]), now(29), wall()).err(),
        Some(Error::Conflict)
    );
    assert_eq!(
        ep.push(fragment(&cells[1]), now(29), wall()).err(),
        Some(Error::Capacity)
    );
    ep.clean(now(30)).unwrap();
    assert_eq!(ep.buffered(), 0);
    assert_eq!(ep.clean(now(29)), Err(Error::Time));
}
#[test]
fn full_frame_integrity_expiry_and_message_id() {
    let mut ep = Endpoint::new(1, 4096).unwrap();
    let mut full = make(&[1; 9]).encode(Format::Full).unwrap();
    let mut body = vec![0, 0, 25];
    body.extend_from_slice(&full);
    let cell = wrap(&body).unwrap();
    // Expiry equality is inside the 60 s grace; one millisecond past it fails.
    assert!(
        ep.push(fragment(&cell), now(0), Timestamp::from_millis(60_000))
            .is_ok()
    );
    let mut fresh_ep = Endpoint::new(1, 4096).unwrap();
    assert_eq!(
        fresh_ep
            .push(fragment(&cell), now(0), Timestamp::from_millis(120_001))
            .err(),
        Some(Error::Time)
    );
    body[19] ^= 1;
    assert_eq!(
        ep.push(fragment(&wrap(&body).unwrap()), now(1), wall())
            .err(),
        Some(Error::Message)
    );
    let mut first = vec![8, 0, 0, 0, 10, 0, 24];
    let last = full.pop().unwrap();
    first.extend_from_slice(&full);
    ep.push(fragment(&wrap(&first).unwrap()), now(2), wall())
        .unwrap();
    let tail = wrap(&[0x83, 0, 0, 0, 10, 0, 1, last]).unwrap();
    assert_eq!(
        ep.push(fragment(&tail), now(2), wall()).err(),
        Some(Error::Conflict)
    );
    assert_eq!(ep.buffered(), 0);
}

fn make_id(id: u32, body: &[u8]) -> Message<'_> {
    Message::new(
        ghosts_i2p_protocol::i2np::Kind::Data,
        MessageId::new(id),
        Timestamp::from_millis(60_000),
        body,
    )
    .unwrap()
}

fn deliver(cells: &[Packed]) -> Vec<Vec<u8>> {
    let mut endpoint = Endpoint::new(4, 4096).unwrap();
    let mut done = Vec::new();
    for cell in cells {
        for fragment in unpack(cell.cell()).unwrap() {
            if let Some(complete) = endpoint.push(fragment, now(1), wall()).unwrap() {
                done.push(complete.message().payload().to_vec());
            }
        }
    }
    done
}

#[test]
fn gateway_coalesces_short_messages_and_flushes_by_heuristic() {
    let a = [1u8; 400];
    let b = [2u8; 400];
    let c = [3u8; 400];
    let ma = make_id(1, &a);
    let mb = make_id(2, &b);
    let mc = make_id(3, &c);
    let mut gateway = GatewayBuffer::new();
    assert_eq!(gateway.buffered(), 0);
    assert!(gateway.push(Delivery::Local, &ma).unwrap().is_empty());
    assert_eq!(gateway.buffered(), 419);
    assert!(gateway.push(Delivery::Local, &mb).unwrap().is_empty());
    assert_eq!(gateway.buffered(), 838);
    // The third frame needs 419 bytes but only 165 remain.
    let mut cells = gateway.push(Delivery::Local, &mc).unwrap();
    assert_eq!(cells.len(), 1);
    cells.extend(gateway.finish().unwrap());
    assert!(gateway.finish().unwrap().is_empty());
    assert_eq!(cells.len(), 2);
    assert_eq!(gateway.buffered(), 0);
    // The first cell carries two complete messages, the second carries one.
    assert_eq!(unpack(cells[0].cell()).unwrap().len(), 2);
    assert_eq!(unpack(cells[1].cell()).unwrap().len(), 1);
    let done = deliver(&cells);
    assert_eq!(done, vec![a.to_vec(), b.to_vec(), c.to_vec()]);
}

#[test]
fn gateway_last_follow_on_shares_cell_with_next_message() {
    let long = vec![4u8; 1100];
    let short = vec![5u8; 10];
    let ml = make_id(10, &long);
    let ms = make_id(11, &short);
    let mut gateway = GatewayBuffer::new();
    let first = gateway.push(Delivery::Local, &ml).unwrap();
    assert_eq!(first.len(), 1);
    // The last follow-on stays open so the small message can follow it.
    assert!(gateway.push(Delivery::Local, &ms).unwrap().is_empty());
    let tail = gateway.finish().unwrap();
    assert_eq!(tail.len(), 1);
    let cell1 = unpack(first[0].cell()).unwrap();
    assert_eq!(cell1.len(), 1);
    assert_eq!(cell1[0].number, 0);
    assert!(!cell1[0].last);
    assert_eq!(unpack(tail[0].cell()).unwrap().len(), 2);
    let mut cells = first;
    cells.extend(tail);
    let done = deliver(&cells);
    assert_eq!(done, vec![long, short]);
}

#[test]
fn gateway_heuristic_fills_remaining_space_for_large_fragment() {
    let first = vec![6u8; 780];
    let second = vec![7u8; 985];
    let m1 = make_id(20, &first);
    let m2 = make_id(21, &second);
    let mut gateway = GatewayBuffer::new();
    assert!(gateway.push(Delivery::Local, &m1).unwrap().is_empty());
    assert_eq!(gateway.buffered(), 799);
    // fullMsgLen 1004 with 204 bytes remaining: the reference heuristic
    // (nonFit 8 <= 204 and 204 >= 1004/5) starts the first fragment here
    // instead of flushing the partial cell.
    let head = gateway.push(Delivery::Local, &m2).unwrap();
    assert_eq!(head.len(), 1);
    let tail = gateway.finish().unwrap();
    assert_eq!(tail.len(), 1);
    let cell1 = unpack(head[0].cell()).unwrap();
    assert_eq!(cell1.len(), 2);
    assert!(cell1[0].id.is_none());
    assert_eq!(cell1[1].number, 0);
    assert_eq!(cell1[1].body.len(), 197);
    assert!(!cell1[1].last);
    let mut cells = head;
    cells.extend(tail);
    let done = deliver(&cells);
    assert_eq!(done, vec![first, second]);
}

#[test]
fn gateway_discard_drops_partial_cell_without_output() {
    let body = [8u8; 32];
    let message = make_id(30, &body);
    let mut gateway = GatewayBuffer::new();
    assert!(gateway.push(Delivery::Local, &message).unwrap().is_empty());
    assert_eq!(gateway.buffered(), 51);
    gateway.discard();
    assert_eq!(gateway.buffered(), 0);
    assert!(gateway.finish().unwrap().is_empty());
}
