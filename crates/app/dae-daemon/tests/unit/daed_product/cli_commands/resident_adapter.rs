use super::*;

#[test]
fn resident_adapter_udp_live_accepts_hex_payload() {
    let (config, target, payload, response_hex) = parse_resident_adapter_udp_live_args(&[
        "-c".to_owned(),
        "/tmp/config.dae".to_owned(),
        "--target".to_owned(),
        "127.0.0.1:3478".to_owned(),
        "--payload-hex".to_owned(),
        "00 01 21 12 a4 42".to_owned(),
        "--response-hex".to_owned(),
    ])
    .unwrap();

    assert_eq!(config, PathBuf::from("/tmp/config.dae"));
    assert_eq!(target, "127.0.0.1:3478".parse::<SocketAddr>().unwrap());
    assert_eq!(payload, vec![0x00, 0x01, 0x21, 0x12, 0xa4, 0x42]);
    assert!(response_hex);
}

#[test]
fn resident_adapter_udp_live_rejects_invalid_hex_payload() {
    let err = parse_resident_adapter_udp_live_args(&[
        "-c".to_owned(),
        "/tmp/config.dae".to_owned(),
        "--target".to_owned(),
        "127.0.0.1:3478".to_owned(),
        "--payload-hex".to_owned(),
        "001".to_owned(),
    ])
    .unwrap_err();

    assert!(err.contains("full bytes"));
}

#[test]
fn resident_adapter_udp_live_rejects_multiple_payload_sources() {
    let err = parse_resident_adapter_udp_live_args(&[
        "-c".to_owned(),
        "/tmp/config.dae".to_owned(),
        "--target".to_owned(),
        "127.0.0.1:3478".to_owned(),
        "--payload".to_owned(),
        "probe".to_owned(),
        "--payload-hex".to_owned(),
        "00".to_owned(),
    ])
    .unwrap_err();

    assert!(err.contains("only one payload source"));
}
