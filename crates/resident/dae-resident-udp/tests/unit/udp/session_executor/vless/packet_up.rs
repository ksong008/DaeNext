use super::*;
use tokio::sync::oneshot;

#[test]
fn h3_packet_up_scalar_limit_keeps_batch_inactive() {
    let mut session = VlessXhttpH3UdpSession {
        inner: VlessXhttpH2UdpSession {
            packet_pipeline: Some(XhttpPacketUpPipeline::for_test(2)),
            ..Default::default()
        },
    };
    assert!(!session.begin_packet_up_batch(1));
    assert!(session.inner.packet_up_batch.is_none());
}

#[tokio::test]
async fn h3_packet_up_late_failure_leaves_buffered_reply_readable() {
    let pipeline = XhttpPacketUpPipeline::for_test(2);
    pipeline.push_test_completion(Box::pin(async { Err("rejected earlier POST".into()) }));
    let mut session = VlessXhttpH3UdpSession {
        inner: VlessXhttpH2UdpSession {
            packet_pipeline: Some(pipeline),
            upload_http_version: Some(ResidentXhttpHttpVersion::H3),
            packet_up_actor: true,
            response_header_seen: true,
            response_plaintext: b"\0\x04pong".as_slice().into(),
            ..Default::default()
        },
    };
    assert!(
        session
            .poll_response()
            .await
            .unwrap()
            .unwrap()
            .reply_forwarded
    );
    assert_eq!(
        session.poll_response().await.unwrap_err(),
        "xHTTP H3 UDP POST failed: rejected earlier POST"
    );
}

#[tokio::test]
async fn h3_packet_up_failed_flush_preserves_previous_reply() {
    let pipeline = XhttpPacketUpPipeline::for_test(2);
    let mut session = VlessXhttpH3UdpSession {
        inner: VlessXhttpH2UdpSession {
            packet_pipeline: Some(pipeline),
            upload_http_version: Some(ResidentXhttpHttpVersion::H3),
            packet_up_actor: true,
            response_header_seen: true,
            response_plaintext: b"\0\x04pong".as_slice().into(),
            packet_up_batch: Some((BytesMut::from(&b"\0\x01a\0\x01b"[..]), 2)),
            ..Default::default()
        },
    };
    let outcome = session.flush_packet_up_batch().await;
    assert_eq!(outcome.len(), 2);
    assert!(outcome.iter().all(Result::is_err));
    assert!(session.inner.packet_up_batch.is_none());
    let target = "192.0.2.1:5300".parse().unwrap();
    session.inner.fixed_target.bind(target, "test").unwrap();
    let mut reply = session.poll_response().await.unwrap().unwrap();
    let expected = reply.fixed_target_expectation(target);
    assert_eq!(
        reply
            .take_fixed_target_payload(expected)
            .into_payload()
            .unwrap(),
        b"pong"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn xhttp_udp_download_progresses_while_packet_up_completion_is_pending() {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .uri("https://xhttp.test/download")
        .body(())
        .unwrap();
    let (response, _) = sender.send_request(request, true).unwrap();
    let (body_release_tx, body_release_rx) = oneshot::channel();
    let (download_read_tx, download_read_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let mut server = h2::server::handshake(server_io).await.unwrap();
        let (_request, mut response) = server.accept().await.unwrap().unwrap();
        let response_task = tokio::spawn(async move {
            let mut body = response
                .send_response(http::Response::new(()), false)
                .unwrap();
            body_release_rx.await.unwrap();
            body.send_data(Bytes::from_static(b"\0\0\0\x04pong"), true)
                .unwrap();
        });
        tokio::pin!(response_task);
        loop {
            tokio::select! {
                result = &mut response_task => {
                    result.unwrap();
                    break;
                }
                accepted = server.accept() => {
                    assert!(accepted.is_none(), "unexpected extra xHTTP UDP download request");
                }
            }
        }
        tokio::pin!(download_read_rx);
        loop {
            tokio::select! {
                result = &mut download_read_rx => {
                    result.unwrap();
                    break;
                }
                accepted = server.accept() => {
                    assert!(accepted.is_none(), "unexpected extra xHTTP UDP download request");
                }
            }
        }
    });
    let response = response.await.unwrap();

    let (completion_tx, completion_rx) = oneshot::channel::<Result<(), String>>();
    let pipeline = XhttpPacketUpPipeline::for_test(2);
    pipeline.push_test_completion(Box::pin(async move {
        completion_rx
            .await
            .map_err(|_| "test packet-up completion sender dropped".to_owned())?
    }));
    let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let mut session = VlessXhttpH2UdpSession {
        packet_pipeline: Some(pipeline),
        download: Some(XhttpDownloadClient::H2 {
            recv: response.into_body().into(),
            _keepalive_sender: Some(sender),
            connection_task: Some(connection_task),
            xmux_lease: None,
        }),
        ..VlessXhttpH2UdpSession::default()
    };
    session
        .fixed_target
        .bind(target, "VLESS xHTTP UDP session")
        .unwrap();

    body_release_tx.send(()).unwrap();
    let mut response = time::timeout(Duration::from_secs(1), session.wait_response())
        .await
        .expect("pending packet-up completion blocked xHTTP UDP download")
        .unwrap()
        .unwrap();
    let expectation = response.fixed_target_expectation(target);
    assert_eq!(
        response
            .take_fixed_target_payload(expectation)
            .into_payload()
            .unwrap(),
        b"pong"
    );
    download_read_tx.send(()).unwrap();
    assert!(session.packet_pipeline.as_ref().unwrap().has_in_flight());

    completion_tx.send(Ok(())).unwrap();
    let _ = time::timeout(Duration::from_secs(1), session.poll_response())
        .await
        .expect("xHTTP UDP completion reclaim blocked");
    assert!(!session.packet_pipeline.as_ref().unwrap().has_in_flight());
    time::timeout(Duration::from_secs(1), session.shutdown())
        .await
        .expect("xHTTP UDP shutdown blocked");
    time::timeout(Duration::from_secs(1), server_task)
        .await
        .expect("xHTTP UDP fixture server did not stop")
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn xhttp_udp_packet_up_completion_error_is_terminal() {
    let pipeline = XhttpPacketUpPipeline::for_test(2);
    pipeline.push_test_completion(Box::pin(async { Err("packet-up failed".to_owned()) }));
    let mut session = VlessXhttpH2UdpSession {
        packet_pipeline: Some(pipeline),
        ..VlessXhttpH2UdpSession::default()
    };

    assert_eq!(
        session.poll_response().await.unwrap_err(),
        "packet-up failed"
    );
}
