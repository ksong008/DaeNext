use super::*;

#[test]
fn trojan_udp_stream_session_pops_concatenated_response_packets() {
    let first = trojan_packet::udp_packet("1.2.3.4:443", b"one").unwrap();
    let second = trojan_packet::udp_packet("example.com:53", b"two").unwrap();
    let mut session = TrojanUdpStreamSession::tls("password".to_owned());
    session.response_plaintext.extend_from_slice(&first);
    session.response_plaintext.extend_from_slice(&second);

    assert_eq!(
        session
            .try_pop_response_packet()
            .unwrap()
            .map(|packet| packet.payload),
        Some(b"one".to_vec()),
    );
    assert_eq!(
        session
            .try_pop_response_packet()
            .unwrap()
            .map(|packet| packet.payload),
        Some(b"two".to_vec()),
    );
    assert_eq!(session.try_pop_response_packet().unwrap(), None);
    assert_eq!(session.response_plaintext_cursor, 0);
    assert!(session.response_plaintext.is_empty());
}

#[test]
fn trojan_udp_response_source_is_verified_before_forwarding() {
    let expected: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let other: SocketAddr = "192.0.2.2:53".parse().unwrap();
    let packet = trojan_packet::udp_packet(&other.to_string(), b"response").unwrap();
    let mut session = TrojanUdpStreamSession::tls("password".to_owned());
    session.response_plaintext.extend_from_slice(&packet);
    let packet = session.try_pop_response_packet().unwrap().unwrap();
    let mut response = session.response_result(packet);
    let expectation = response.fixed_target_expectation(expected);
    assert_eq!(
        response.take_fixed_target_payload(expectation).validation(),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::UnexpectedWireSource)
    );
}

#[test]
fn trojan_udp_stream_pending_result_reports_each_carrier() {
    for (session, expected_executor, expected_reuse) in [
        (
            TrojanUdpStreamSession::tls("password".to_owned()),
            "tokio-stream-session",
            "tls-stream-reused",
        ),
        (
            TrojanUdpStreamSession::websocket("password".to_owned()),
            "tokio-wrapper-stream-session",
            "tls-websocket-tunnel-reused",
        ),
        (
            TrojanUdpStreamSession::httpupgrade("password".to_owned()),
            "tokio-wrapper-stream-session",
            "tls-httpupgrade-tunnel-reused",
        ),
        (
            TrojanUdpStreamSession::grpc("password".to_owned()),
            "tokio-h2-wrapper-stream-session",
            "tls-grpc-h2-stream-reused",
        ),
    ] {
        let pending = session.pending_response_result();
        assert!(!pending.reply_forwarded);
        assert!(pending.payload_for_test().is_empty());
        assert_eq!(pending.execution_label, "tls-udp-over-tcp");
        assert_eq!(pending.session_executor, Some(expected_executor));
        assert_eq!(pending.underlay_reuse, Some(expected_reuse));
    }
}
