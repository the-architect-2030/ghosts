use ghosts_destination::streaming::*;

#[test]
fn literal_packet_codec_and_bounds() {
    let p = Packet {
        send_stream: 0x01020304,
        receive_stream: 0x05060708,
        seqn: 9,
        ack_through: 8,
        nacks: vec![7, 5],
        resend_delay: 1,
        flags: FLAG_SYN | FLAG_NO_ACK,
        options: vec![1, 2, 3],
        payload: b"abc".to_vec(),
    };
    let bytes = p.encode(MAX_PACKET_SIZE).unwrap();
    assert_eq!(&bytes[..4], &[1, 2, 3, 4]);
    assert_eq!(bytes[16], 2);
    assert_eq!(bytes.len(), 22 + 8 + 3 + 3);
    assert_eq!(Packet::decode(&bytes).unwrap(), p);
    for end in [0, 1, 16, 21, 25, 29, 32] {
        assert!(Packet::decode(&bytes[..end]).is_err());
    }
    let mut bad = p.clone();
    bad.nacks = vec![0; MAX_NACKS + 1];
    assert_eq!(bad.encode(MAX_PACKET_SIZE).err(), Some(Error::NackCount));
    let mut too_big = p;
    too_big.payload = vec![0; MTU];
    assert_eq!(too_big.encode(MTU).err(), Some(Error::Length));
}

#[test]
fn handshake_data_reordering_window_resend_and_close() {
    let mut a = Connection::new(1);
    let mut b = Connection::new(2);
    let syn = a.connect().unwrap();
    let (_, reply) = b.receive(syn).unwrap();
    let reply = reply.unwrap();
    assert_eq!(reply.flags & FLAG_SYN, FLAG_SYN);
    let (_, ack) = a.receive(reply).unwrap();
    let ack = ack.unwrap();
    b.receive(ack).unwrap();
    assert_eq!(a.state, State::Established);
    assert_eq!(b.state, State::Established);
    let packets = a.write(b"hello world").unwrap();
    assert_eq!(packets.len(), 1);
    let (data, reply) = b.receive(packets[0].clone()).unwrap();
    assert_eq!(data, b"hello world");
    assert!(reply.is_some());
    // Replay of same data is ignored without duplicating bytes.
    let (dup, _) = b.receive(packets[0].clone()).unwrap();
    assert!(dup.is_empty());
    assert_eq!(b.received(), b"hello world");

    // Out-of-order packets are buffered and delivered in sequence; window is bounded.
    let mut c = Connection::new(3);
    let mut d = Connection::new(4);
    let syn = c.connect().unwrap();
    let (_, reply) = d.receive(syn).unwrap();
    let (_, ack) = c.receive(reply.unwrap()).unwrap();
    let _ = d.receive(ack.unwrap()).unwrap();
    let first = c.write(b"one").unwrap().remove(0);
    let second = c.write(b"two").unwrap().remove(0);
    let (out, _) = d.receive(second).unwrap();
    assert!(out.is_empty());
    let (out, _) = d.receive(first).unwrap();
    assert_eq!(out, b"onetwo");
    // Fill the sender window and reject further writes.
    let mut e = Connection::new(5);
    let mut f = Connection::new(6);
    let syn = e.connect().unwrap();
    let (_, reply) = f.receive(syn).unwrap();
    let (_, ack) = e.receive(reply.unwrap()).unwrap();
    let _ = f.receive(ack.unwrap()).unwrap();
    for i in 0..INITIAL_WINDOW {
        let p = e.write(&[i as u8]).unwrap().remove(0);
        let _ = f.receive(p).unwrap();
    }
    assert_eq!(e.write(b"x").err(), Some(Error::Window));
    let resend = e.resend().unwrap().unwrap();
    assert_eq!(resend.seqn, 0);
    let close = a.close().unwrap();
    assert_eq!(close.flags & FLAG_CLOSE, FLAG_CLOSE);
    assert_eq!(a.state, State::Closed);
    let reset = b.reset();
    assert_eq!(reset.flags & FLAG_RESET, FLAG_RESET);
    assert_eq!(b.state, State::Closed);
}

#[test]
fn configured_window_and_interactive_profile_are_advertised() {
    let mut a = Connection::new_with_options(1, 3, true);
    let mut b = Connection::new(2);
    assert_eq!(a.window, 3);
    let syn = a.connect().unwrap();
    assert_eq!(
        syn.flags & FLAG_PROFILE_INTERACTIVE,
        FLAG_PROFILE_INTERACTIVE
    );
    let (_, reply) = b.receive(syn).unwrap();
    let (_, ack) = a.receive(reply.unwrap()).unwrap();
    b.receive(ack.unwrap()).unwrap();
    for i in 0..3 {
        a.write(&[i]).unwrap();
    }
    assert_eq!(a.write(b"x").err(), Some(Error::Window));
    assert_eq!(Connection::new_with_options(3, 0, false).window, MIN_WINDOW);
    assert_eq!(
        Connection::new_with_options(4, 9999, false).window,
        MAX_WINDOW
    );
}

#[test]
fn pure_acks_do_not_loop_and_window_reopens() {
    let mut a = Connection::new(10);
    let mut b = Connection::new(20);
    let syn = a.connect().unwrap();
    let (_, reply) = b.receive(syn).unwrap();
    let (_, ack) = a.receive(reply.unwrap()).unwrap();
    // The handshake ACK has no payload; it must not generate another ACK.
    let (_, response) = b.receive(ack.unwrap()).unwrap();
    assert!(response.is_none());
    for i in 0..INITIAL_WINDOW {
        let packet = a.write(&[i as u8]).unwrap().remove(0);
        let (_, ack) = b.receive(packet).unwrap();
        let ack = ack.unwrap();
        let (_, loop_reply) = a.receive(ack).unwrap();
        assert!(loop_reply.is_none());
    }
    assert_eq!(a.unacked(), 0);
    // Once the peer acknowledged earlier packets, the sender window reopens.
    let packet = a.write(b"after-window").unwrap().remove(0);
    b.receive(packet).unwrap();
    assert!(b.received().ends_with(b"after-window"));
}
