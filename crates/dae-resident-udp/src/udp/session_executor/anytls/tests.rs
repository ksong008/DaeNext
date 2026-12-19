use super::*;

fn test_anytls_binding() -> ResidentProxyBinding {
    let mut proxy = test_anytls_proxy();
    proxy.materialize_execution();
    ResidentProxyBinding::configuration(Arc::new(proxy))
        .expect("materialized AnyTLS UDP test binding")
}

#[test]
fn anytls_udp_stream_pending_result_does_not_forward_empty_reply() {
    let session = AnyTlsPacketStreamSession::new(test_anytls_binding(), None);
    let pending = session.pending_response_result();
    assert!(!pending.reply_forwarded);
    assert!(pending.payload_for_test().is_empty());
    assert_eq!(pending.execution_label, "frame-tls-udp-packet-stream");
    assert_eq!(pending.session_executor, Some("tokio-stream-session"));
    assert_eq!(pending.underlay_reuse, Some("tls-frame-stream-reused"));
}

#[test]
fn anytls_udp_stream_pops_concatenated_packet_payloads() {
    let first = anytls_link::packet_next_write(b"one").unwrap();
    let second = anytls_link::packet_next_write(b"two").unwrap();
    let mut session = AnyTlsPacketStreamSession::new(test_anytls_binding(), None);
    session.response_plaintext.extend_from_slice(&first);
    session.response_plaintext.extend_from_slice(&second);

    assert_eq!(
        session.try_pop_response_payload().unwrap(),
        Some(b"one".to_vec())
    );
    assert_eq!(
        session.try_pop_response_payload().unwrap(),
        Some(b"two".to_vec())
    );
    assert_eq!(session.try_pop_response_payload().unwrap(), None);
}

#[test]
fn anytls_udp_stream_response_is_bound_to_its_fixed_target() {
    let expected: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let other: SocketAddr = "192.0.2.2:53".parse().unwrap();
    let mut session = AnyTlsPacketStreamSession::new(test_anytls_binding(), None);
    session
        .fixed_target
        .bind(expected, "AnyTLS UDP packet stream")
        .unwrap();
    assert!(
        session
            .fixed_target
            .bind(other, "AnyTLS UDP packet stream")
            .is_err()
    );

    let mut response = session.response_result(b"response".to_vec());
    let expectation = response.fixed_target_expectation(expected);
    assert_eq!(
        response.take_fixed_target_payload(expectation).validation(),
        UdpFixedTargetValidation::Validated
    );
}

fn test_anytls_proxy() -> ResidentProxyPlan {
    super::super::super::tests::tests::test_udp_proxy(ResidentProxyProtocolPlan::AnyTlsTcpTls {
        auth: "auth".to_owned(),
    })
}
