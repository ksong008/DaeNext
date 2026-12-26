use super::*;
use std::net::UdpSocket as StdUdpSocket;
use std::thread;

#[tokio::test(flavor = "current_thread")]
async fn direct_udp_session_can_exchange_with_local_echo() {
    let upstream = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut buf = [0_u8; 64];
        let (read, peer) = upstream.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..read], b"ping");
        upstream.send_to(b"pong", peer).unwrap();
    });

    let mut session = DirectUdpSession::open(upstream_addr, 0).await.unwrap();
    session.send(b"ping", upstream_addr).await.unwrap();
    time::timeout(Duration::from_secs(1), session.wait_readable())
        .await
        .expect("direct UDP response readiness timeout")
        .unwrap();
    let (peer, payload) = session
        .try_recv_response()
        .unwrap()
        .expect("direct UDP response");
    assert_eq!(peer, upstream_addr);
    assert_eq!(payload, b"pong");
    server.join().unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn direct_udp_session_preserves_near_maximum_datagram() {
    const PAYLOAD_BYTES: usize = 60 * 1024;
    let upstream = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let payload = vec![0x5a; PAYLOAD_BYTES];
    let expected = payload.clone();
    let server = thread::spawn(move || {
        let mut buf = vec![0_u8; UDP_DIRECT_RESPONSE_CAPACITY];
        let (read, peer) = upstream.recv_from(&mut buf).unwrap();
        assert_eq!(read, PAYLOAD_BYTES);
        upstream.send_to(&buf[..read], peer).unwrap();
    });

    let mut session = DirectUdpSession::open(upstream_addr, 0).await.unwrap();
    session.send(&payload, upstream_addr).await.unwrap();
    time::timeout(Duration::from_secs(2), session.wait_readable())
        .await
        .expect("near-maximum direct UDP response readiness timeout")
        .unwrap();
    let (_, response) = session.try_recv_response().unwrap().unwrap();
    assert_eq!(response, expected);
    server.join().unwrap();
    let allocation = response.as_ptr();
    // Simulate a buffer returned with the previous datagram still in it.
    session.response_buf = response;
    let upstream = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    for payload in [b"short".as_slice(), b"".as_slice()] {
        upstream
            .send_to(payload, session.socket.local_addr().unwrap())
            .unwrap();
        time::timeout(Duration::from_secs(1), session.wait_readable())
            .await
            .unwrap()
            .unwrap();
        let (sender, response) = session.try_recv_response().unwrap().unwrap();
        assert_eq!(sender, upstream.local_addr().unwrap());
        assert_eq!(response, payload);
        assert_eq!(response.as_ptr(), allocation);
        session.recycle_response_buffer(response);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn direct_udp_session_waits_for_socket_readiness_without_polling() {
    let upstream = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let session = DirectUdpSession::open(upstream_addr, 0).await.unwrap();

    assert!(
        time::timeout(Duration::from_millis(20), session.wait_readable())
            .await
            .is_err(),
        "an idle direct UDP socket must remain pending"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn direct_udp_session_releases_idle_max_datagram_buffer() {
    let upstream = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let mut session = DirectUdpSession::open(upstream.local_addr().unwrap(), 0)
        .await
        .unwrap();
    session.response_buf.resize(UDP_DIRECT_RESPONSE_CAPACITY, 0);
    let timeout = Duration::from_secs(30);
    let now = time::Instant::now();
    session.response_buffer_last_used = now.checked_sub(timeout + Duration::from_secs(1));
    assert!(session.reclaim_response_buffer_if_idle(now, timeout));
    assert_eq!(session.response_buf.capacity(), 0);
    assert!(session.response_buffer_last_used.is_none());
}

#[test]
fn direct_udp_session_key_separates_mark_and_family() {
    let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 10000);
    let dst = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 3478);
    let key = UdpDirectSessionKey::new(peer, dst, 0x1234);
    let same = UdpDirectSessionKey::new(peer, dst, 0x1234);
    let other_mark = UdpDirectSessionKey::new(peer, dst, 0x5678);
    assert_eq!(key, same);
    assert_ne!(key, other_mark);
    assert_eq!(key.to_value()["packetSemantics"], "direct");
    assert_eq!(key.to_value()["directMark"], 0x1234);
    assert_eq!(
        key.to_value()["sourceContract"]["compatibilityMode"],
        "strict-fixed-target"
    );
}

#[test]
fn direct_udp_drops_datagrams_from_a_different_wire_source() {
    let expected: SocketAddr = "192.0.2.10:3478".parse().unwrap();
    let unexpected: SocketAddr = "192.0.2.11:3478".parse().unwrap();
    let accepted = validate_direct_udp_response(expected, expected, b"accepted".to_vec());
    assert_eq!(accepted.validation(), UdpFixedTargetValidation::Validated);
    assert_eq!(accepted.into_payload().unwrap(), b"accepted");

    let rejected = validate_direct_udp_response(expected, unexpected, b"rejected".to_vec());
    assert_eq!(
        rejected.validation(),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::UnexpectedWireSource)
    );
    assert_eq!(rejected.payload_len(), b"rejected".len());
    assert!(rejected.into_payload().is_err());
}

impl DirectUdpSession {
    pub(super) async fn send(&self, payload: &[u8], target: SocketAddr) -> Result<(), String> {
        self.send_batch(&mut [payload], |payload| UdpSendMessage {
            payload,
            peer: Some(target),
        })
        .await
        .remove(0)
    }
}
