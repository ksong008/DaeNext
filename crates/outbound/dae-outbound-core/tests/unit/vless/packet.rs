use super::*;

#[test]
fn vision_udp443_policy_uses_the_official_wire_flow() {
    use super::super::contract::XTLS_RPRX_VISION_UDP443;
    for mux in [false, true] {
        let request =
            |flow| request_header(&[0; 16], flow, "tcp", "192.0.2.1:443", mux, &[]).unwrap();
        assert_eq!(request(XTLS_RPRX_VISION), request(XTLS_RPRX_VISION_UDP443));
    }
}

#[test]
fn udp_first_write_rejects_oversized_payload_instead_of_truncating() {
    let key = [0_u8; 16];
    let oversized = vec![0_u8; u16::MAX as usize + 1];
    let err = first_write_bytes(&key, "", "udp", "fixture.invalid:53", false, &oversized)
        .unwrap_err()
        .to_string();
    assert!(err.contains("udp payload too long"));

    let max = vec![0_u8; u16::MAX as usize];
    assert!(first_write_bytes(&key, "", "udp", "fixture.invalid:53", false, &max).is_ok());
}
