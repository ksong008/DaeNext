use super::*;

#[test]
fn datagram_size_preflight_matches_ss2022_wire_encodings() {
    for (cipher, key, nonce_len) in [
        ("2022-blake3-aes-128-gcm", "AAAAAAAAAAAAAAAAAAAAAA==", 0),
        (
            "2022-blake3-aes-256-gcm",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            0,
        ),
        (
            "2022-blake3-chacha20-poly1305",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            24,
        ),
    ] {
        for identities in [false, true] {
            if nonce_len != 0 && identities {
                continue;
            }
            let password = if identities {
                format!("{key}:{key}")
            } else {
                key.to_owned()
            };
            let plan = super::super::tests::tests::test_udp_proxy(
                ResidentProxyProtocolPlan::Shadowsocks2022Tcp {
                    cipher: cipher.to_owned(),
                    password: password.clone(),
                    salt_len: if key.len() == 24 { 16 } else { 32 },
                    packet_nonce_len: nonce_len,
                },
            );
            let binding = ResidentProxyBinding::configuration(Arc::new(plan)).unwrap();
            for target in ["127.0.0.1:53", "[::1]:53"] {
                let target: SocketAddr = target.parse().unwrap();
                let mut codec = Ss2022UdpCodec::new(cipher, &password, [1; 8]).unwrap();
                let nonce = vec![2; nonce_len];
                let overhead = codec
                    .encode_client_packet(&target.to_string(), &[], 1, Some(&nonce))
                    .unwrap()
                    .wire
                    .len();
                let limit = 65507 - overhead;
                let encoded = codec
                    .encode_client_packet(&target.to_string(), &vec![0; limit], 1, Some(&nonce))
                    .unwrap();
                assert_eq!(encoded.wire.len(), 65507);
                assert!(
                    UdpSessionExecutor::validate_datagram_payload_size(&binding, target, limit)
                        .is_ok()
                );
                assert!(
                    UdpSessionExecutor::validate_datagram_payload_size(&binding, target, limit + 1)
                        .is_err()
                );
            }
        }
    }
}

#[test]
fn shadowsocks_datagram_pending_result_does_not_forward_empty_reply() {
    let session =
        ShadowsocksAeadDatagramSession::new("aes-128-gcm".to_owned(), "password".to_owned(), 16);
    let pending = session.pending_response_result();
    assert!(!pending.reply_forwarded);
    assert!(pending.payload_for_test().is_empty());
    assert_eq!(pending.execution_label, "udp-datagram-aead");
    assert_eq!(pending.session_executor, Some("tokio-datagram-relay"));
    assert_eq!(pending.underlay_reuse, Some("udp-socket-reused"));
}

#[test]
fn shadowsocks_2022_datagram_pending_result_does_not_forward_empty_reply() {
    let session = Shadowsocks2022DatagramSession::new(
        "2022-blake3-aes-128-gcm".to_owned(),
        "password".to_owned(),
        16,
    );
    let pending = session.pending_response_result();
    assert!(!pending.reply_forwarded);
    assert!(pending.payload_for_test().is_empty());
    assert_eq!(pending.execution_label, "udp-datagram-aead-2022");
    assert_eq!(pending.session_executor, Some("tokio-datagram-relay"));
    assert_eq!(
        pending.underlay_reuse,
        Some("udp-socket-and-codec-session-reused")
    );
}

#[test]
fn socks5_datagram_pending_result_does_not_forward_empty_reply() {
    let session = Socks5UdpAssociateSession::default();
    let pending = session.pending_response_result();
    assert!(!pending.reply_forwarded);
    assert!(pending.payload_for_test().is_empty());
    assert_eq!(pending.execution_label, "socks5-udp-associate");
    assert_eq!(pending.session_executor, Some("tokio-socks5-udp-associate"));
    assert_eq!(
        pending.underlay_reuse,
        Some("tcp-control-and-udp-relay-reused")
    );
}
