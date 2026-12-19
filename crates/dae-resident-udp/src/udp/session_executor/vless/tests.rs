use super::*;

#[test]
fn xudp_vision_uuid_is_present_on_every_new_carrier() {
    let session = VlessXudpStreamSession::default();
    let key = [0xaa; 16];
    let payload = vec![0x01, 0x02];
    let opening = session.request_frame(payload.clone(), key, true);
    let retry = session.request_frame(payload.clone(), key, true);
    let followup = session.request_frame(payload.clone(), key, false);

    assert_eq!(opening[..16], key);
    assert_eq!(retry[..16], key);
    assert_eq!(followup[0], VISION_COMMAND_CONTINUE);
    assert_eq!(followup[5..7], payload);
}

#[tokio::test]
async fn xudp_vision_first_write_failure_retries_with_a_new_carrier_uuid() {
    use dae_outbound::shared_transport::test_support::{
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
        crate::udp::tests::tests::test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
            key,
            encryption: None,
        });
    proxy.protocol = "vless";
    proxy.server_host = address.ip().to_string();
    proxy.server_port = address.port();
    proxy.server_name = "localhost".to_owned();
    proxy.flow = dae_outbound_core::vless::contract::XTLS_RPRX_VISION.to_owned();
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
