use super::*;

#[test]
fn xudp_vision_uuid_is_present_on_every_new_carrier() {
    let session = VlessXudpStreamSession::default();
    let key = [0xaa; 16];
    let payload = vec![0x01, 0x02];
    let first = || {
        let mut out = Vec::new();
        append_xudp_frame(
            &mut out,
            Some("192.0.2.7:53".parse().unwrap()),
            &payload,
            Some(key),
        )
        .unwrap();
        out
    };
    let opening = first();
    let retry = first();
    let followup = session.request_frame(&payload, key).unwrap();
    assert_eq!(opening[..16], key);
    assert_eq!(retry[..16], key);
    assert_eq!(followup[0], VISION_COMMAND_CONTINUE);
    assert_eq!(
        followup[5..13 + payload.len()],
        xudp_keep_frame(&payload).unwrap()
    );
}

#[tokio::test]
async fn xudp_vision_first_write_failure_retries_with_a_new_carrier_uuid() {
    use protocols::shared_transport::test_support::{
        self_signed_tls_identity, tls13_server_config,
    };
    use std::os::fd::AsRawFd;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    let key = [0xaa; 16];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    let acceptor = TlsAcceptor::from(tls13_server_config(&identity, &[]).unwrap());
    let mut proxy =
        crate::udp::tests::test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
            key,
            encryption: None,
        });
    proxy.protocol = "vless";
    proxy.server_host = address.ip().to_string();
    proxy.server_port = address.port();
    proxy.server_name = "localhost".to_owned();
    proxy.flow = dialer::vless::contract::XTLS_RPRX_VISION.to_owned();
    proxy.tls = "tls".to_owned();
    proxy.allow_insecure = true;
    proxy.materialize_execution();
    let binding = ResidentProxyBinding::configuration(Arc::new(proxy)).unwrap();
    let target = "192.0.2.10:53".parse().unwrap();
    let header = packet::request_header(
        &key,
        &binding.plan().flow,
        "tcp",
        XUDP_MUX_TARGET,
        true,
        &[],
    )
    .unwrap();
    let header_len = header.len();

    let mut session = VlessXudpStreamSession::default();
    let (client, first_peer) = time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            open_async_resident_tls_client_with_binding(&binding, false),
            async {
                acceptor
                    .accept(listener.accept().await.unwrap().0)
                    .await
                    .unwrap()
            }
        )
    })
    .await
    .unwrap();
    let mut client = client.unwrap();
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // Close the established TCP socket with a reset before writing the opening frame.
    let reset_on_close = unsafe {
        libc::setsockopt(
            first_peer.get_ref().0.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            std::ptr::from_ref(&linger).cast(),
            std::mem::size_of_val(&linger) as libc::socklen_t,
        )
    };
    assert_eq!(reset_on_close, 0);
    drop(first_peer);
    let mut eof = [0];
    assert_eq!(
        time::timeout(Duration::from_secs(5), client.read(&mut eof))
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::ConnectionReset
    );
    let error = session
        .install_plain_carrier(client, &header)
        .await
        .unwrap_err();
    assert!(error.contains("write VLESS XUDP session first packet"));
    assert!(session.client.is_none());

    time::timeout(Duration::from_secs(5), async {
        let (exchange, ()) = tokio::join!(session.exchange(&binding, target, b"retry"), async {
            let mut stream = acceptor
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut request = vec![0; header_len + key.len()];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(&request[..header_len], &header);
            assert_eq!(&request[header_len..], &key);
        });
        exchange.unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn xudp_maximum_frames_reassemble_with_no_truncated_tail() {
    let key = [0x29; 16];
    for dst in [
        None,
        Some("192.0.2.7:53".parse().unwrap()),
        Some("[2001:db8::7]:53".parse().unwrap()),
    ] {
        let overhead = match dst {
            None => 8,
            Some(SocketAddr::V4(_)) => 16,
            _ => 28,
        };
        for n in [0, 1, 65535 - overhead, 65536 - overhead, 65535] {
            let mut payload = vec![0x11; n];
            if n != 0 {
                payload[n - 1] = 0xee;
            }
            let mut expected = Vec::new();
            append_xudp_frame(&mut expected, dst, &payload, None).unwrap();
            assert_eq!(expected.len(), n + overhead);
            assert_eq!(
                parse_xudp_response_frame(&expected).unwrap().unwrap(),
                (payload, expected.len())
            );
            let mut block = vec![0xfa; 3];
            append_xudp_frame(&mut block, dst, &expected[overhead..], Some(key)).unwrap();
            assert_eq!(block[..3], [0xfa; 3]);
            let mut decoder = VisionUnpadder::new(key);
            if dst.is_none() {
                decoder.state = transport::VisionUnpadState::BlockHeader;
            }
            let mut plain = vec![9, 8];
            for chunk in block[3..].chunks(127) {
                decoder.consume_into(chunk, &mut plain).unwrap();
            }
            assert_eq!(&plain[2..], expected);
            assert_eq!(
                decoder.completed_blocks,
                if expected.len() > 65535 { 2 } else { 1 }
            );
        }
        let mut buf = vec![7];
        assert!(append_xudp_frame(&mut buf, dst, &vec![0; 65536], Some(key)).is_err());
        assert_eq!(buf, [7]);
    }
}

#[test]
fn xudp_coalesced_frames_only_compact_when_appending_and_release_on_drain() {
    let mut session = VlessXudpStreamSession::without_vision();
    session.key = Some([4; 16]);
    session.response_header_seen = true;
    let a = xudp_keep_frame(&[1; 50000]).unwrap();
    let b = xudp_keep_frame(&[2; 40000]).unwrap();
    let c = xudp_keep_frame(&[3; 17]).unwrap();
    for bytes in [&a[..], &b[..], &c[..3]] {
        session.response_plaintext.extend_from_slice(bytes);
    }
    let initial = a.len() + b.len() + 3;
    for (byte, len) in [(1, 50000), (2, 40000)] {
        assert_eq!(
            session.try_pop_response_payload().unwrap().unwrap(),
            vec![byte; len]
        );
        assert_eq!(session.response_xudp_payload.len(), initial);
    }
    assert_eq!(session.response_xudp_pos, initial - 3);
    assert_eq!(session.try_pop_response_payload().unwrap(), None);
    session.response_plaintext.extend_from_slice(&c[3..]);
    assert_eq!(
        session.try_pop_response_payload().unwrap().unwrap(),
        [3; 17]
    );
    assert_eq!(session.response_xudp_pos, 0);
    assert!(session.response_xudp_payload.is_empty());
    assert!(session.response_xudp_payload.capacity() <= 4096);
}

#[test]
fn xudp_metadata_and_keep_wire_are_unchanged() {
    assert_eq!(
        xudp_keep_frame(&[7, 8]).unwrap(),
        [0, 4, 0, 0, XUDP_COMMAND_KEEP, XUDP_OPTION_DATA, 0, 2, 7, 8]
    );
    assert_eq!(
        xudp_new_frame("192.0.2.1:53".parse().unwrap(), &[9]).unwrap(),
        [
            0,
            12,
            0,
            0,
            XUDP_COMMAND_NEW,
            XUDP_OPTION_DATA,
            XUDP_NETWORK_UDP,
            0,
            53,
            1,
            192,
            0,
            2,
            1,
            0,
            1,
            9
        ]
    );
}
