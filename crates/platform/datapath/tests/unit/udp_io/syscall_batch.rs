use super::*;

#[test]
fn batch_receive_retains_compact_payloads_and_preserves_large_datagrams() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver.set_nonblocking(true).unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let pool = UdpPayloadPool::new(8, 1);
    let mut batch = UdpBatchReceiver::new(8);
    let mut packets = Vec::new();
    for size in [0, 192, 1400, 3000, 60_000, 192] {
        let payload = (0..size).map(|i| i as u8).collect::<Vec<_>>();
        sender
            .send_to(&payload, receiver.local_addr().unwrap())
            .unwrap();
        let outcome = batch.try_recv(&receiver, &pool, 8, &mut packets).unwrap();
        assert_eq!(outcome.truncated, 0);
        assert_eq!(packets.len(), 1);
        let packet = packets.pop().unwrap();
        assert_eq!(packet.payload.as_slice(), payload.as_slice());
        assert_eq!(
            packet.payload.retained_capacity(),
            size.max(UDP_RECV_DEFAULT_CAPACITY)
        );
    }
}

#[test]
fn sendmmsg_sends_ipv4_datagrams_without_waiting_for_a_batch() {
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = receiver.local_addr().unwrap();
    let payloads = [b"one".as_slice(), b"two".as_slice(), b"three".as_slice()];
    let datagrams = payloads
        .iter()
        .map(|payload| UdpSendMessage {
            payload,
            peer: Some(target),
        })
        .collect::<Vec<_>>();
    assert_eq!(try_sendmmsg(sender.as_raw_fd(), &datagrams).unwrap(), 3);
    let mut received = Vec::new();
    for _ in 0..3 {
        let mut buf = [0_u8; 16];
        let read = receiver.recv(&mut buf).unwrap();
        received.push(buf[..read].to_vec());
    }
    assert_eq!(
        received,
        vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]
    );
}

#[test]
fn sendmmsg_supports_connected_ipv6_when_available() {
    let Ok(receiver) = UdpSocket::bind("[::1]:0") else {
        return;
    };
    receiver
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let sender = UdpSocket::bind("[::1]:0").unwrap();
    sender.connect(receiver.local_addr().unwrap()).unwrap();
    let payloads = [b"v6-a".as_slice(), b"v6-b".as_slice()];
    let datagrams = payloads
        .iter()
        .map(|payload| UdpSendMessage {
            payload,
            peer: None,
        })
        .collect::<Vec<_>>();
    assert_eq!(try_sendmmsg(sender.as_raw_fd(), &datagrams).unwrap(), 2);
}

#[test]
fn indexed_send_handles_empty_connected_and_partial_suffix() {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    tx.connect(rx.local_addr().unwrap()).unwrap();
    let fd = tx.as_raw_fd();
    assert_eq!(try_sendmmsg(fd, &[]).unwrap(), 0);
    assert_eq!(
        try_sendmmsg_by(fd, 1, |_| UdpSendMessage {
            payload: &[],
            peer: None
        })
        .unwrap(),
        1
    );
    let big = vec![0; 65536];
    let data: [&[u8]; 3] = [b"prefix", &big, b"suffix"];
    let send = |start: usize, len| {
        try_sendmmsg_by(fd, len, |i| UdpSendMessage {
            payload: data[start + i],
            peer: None,
        })
    };
    assert_eq!(send(0, 3).unwrap(), 1);
    assert!(send(1, 1).is_err());
    assert_eq!(send(2, 1).unwrap(), 1);
    for expected in [b"".as_slice(), b"prefix", b"suffix"] {
        let mut buf = [0; 16];
        let n = rx.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], expected);
    }
    rx.set_nonblocking(true).unwrap();
    assert_eq!(
        rx.recv(&mut [0; 8]).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}
