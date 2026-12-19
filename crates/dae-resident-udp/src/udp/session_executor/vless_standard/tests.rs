use super::*;

#[test]
fn standard_udp_stream_response_uses_its_bound_target() {
    let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let mut session = VlessStandardUdpOverStreamSession::plain();
    session
        .fixed_target
        .bind(target, "VLESS standard UDP-over-stream")
        .unwrap();
    let response = session.response_result(b"response".to_vec());
    assert_eq!(
        response.validate_fixed_target(response.fixed_target_expectation(target)),
        UdpFixedTargetValidation::Validated
    );
}
