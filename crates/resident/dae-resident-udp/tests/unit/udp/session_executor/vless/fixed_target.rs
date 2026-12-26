use super::*;

#[test]
fn vision_response_parser_keeps_invalid_command_failed_on_executor_retry() {
    let key = [0_u8; 16];
    let mut wire = vec![VLESS_RESPONSE_VERSION, 0];
    wire.extend_from_slice(&key);
    wire.extend_from_slice(&[0xff, 0, 1, 0, 0]);
    let mut session = VlessXudpStreamSession {
        key: Some(key),
        response_plaintext: wire.as_slice().into(),
        ..Default::default()
    };
    let error = session.try_pop_response_payload().unwrap_err();
    assert_eq!(session.try_pop_response_payload().unwrap_err(), error);
    assert!(session.response_xudp_payload.is_empty());
}

fn assert_response_is_bound(mut response: UdpExchangeResult, target: SocketAddr) {
    let expectation = response.fixed_target_expectation(target);
    assert_eq!(
        response.take_fixed_target_payload(expectation).validation(),
        UdpFixedTargetValidation::Validated
    );
}

#[test]
fn xudp_and_xhttp_responses_use_their_bound_targets() {
    let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let mut xudp = VlessXudpStreamSession::default();
    xudp.fixed_target
        .bind(target, "VLESS Vision XUDP stream")
        .unwrap();
    assert_response_is_bound(xudp.response_result(b"xudp".to_vec()), target);

    let mut xhttp = VlessXhttpH2UdpSession::default();
    xhttp
        .fixed_target
        .bind(target, "VLESS xHTTP UDP session")
        .unwrap();
    assert_response_is_bound(xhttp.response_result(b"xhttp".to_vec()), target);
}
