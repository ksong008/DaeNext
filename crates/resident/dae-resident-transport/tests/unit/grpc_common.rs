use super::*;
use dae_outbound::shared_transport::grpc_hunk_frame;

#[tokio::test]
async fn grpc_payload_driver_drains_response_after_upload_end_stream() {
    let (client_io, server_io) = tokio::io::duplex(1024);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        let reply = async move {
            let mut body = request.into_body();
            let mut uploaded = Vec::new();
            while let Some(data) = body.data().await {
                let data = data.unwrap();
                body.flow_control().release_capacity(data.len()).unwrap();
                uploaded.extend_from_slice(&data);
            }
            assert!(body.is_end_stream());
            let expected: Vec<_> = [b"".as_slice(), b"request", b""]
                .into_iter()
                .flat_map(|data| grpc_hunk_frame(data).unwrap())
                .collect();
            assert_eq!(uploaded, expected);

            let mut send = respond
                .send_response(http::Response::new(()), false)
                .unwrap();
            for chunk in [b"first".as_slice(), b"second"] {
                let frame = grpc_hunk_frame(chunk).unwrap();
                send.send_data(Bytes::copy_from_slice(&frame[..3]), false)
                    .unwrap();
                send.send_data(Bytes::copy_from_slice(&frame[3..]), false)
                    .unwrap();
            }
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            send.send_trailers(trailers).unwrap();
        };
        tokio::pin!(reply);
        tokio::select! {
            () = &mut reply => {},
            _ = connection.accept() => panic!("H2 connection ended before the response"),
        }
        while connection.accept().await.is_some() {}
    });

    time::timeout(Duration::from_secs(3), async {
        let (send, response, connection) =
            open_grpc_h2_stream_on_io(client_io, grpc_payload_test_request(), &[])
                .await
                .unwrap();
        let (mut stream, logical) = tokio::io::duplex(1024);
        let driver = tokio::spawn(open_stream::drive_grpc_h2_payload_stream(
            logical, send, response,
        ));
        stream.write_all(b"request").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"firstsecond");
        driver.await.unwrap().unwrap();
        connection.abort();
    })
    .await
    .expect("gRPC driver failed to drain the response");
    server.abort();
}

#[tokio::test]
async fn grpc_payload_driver_propagates_upload_failure_with_response_pending() {
    let (client_io, server_io) = tokio::io::duplex(1024);
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let _pending_request = connection.accept().await.unwrap().unwrap();
        while connection.accept().await.is_some() {}
    });

    time::timeout(Duration::from_secs(3), async {
        let (mut send, response, connection) =
            open_grpc_h2_stream_on_io(client_io, grpc_payload_test_request(), &[])
                .await
                .unwrap();
        send.send_data(Bytes::new(), true).unwrap();
        let (mut stream, logical) = tokio::io::duplex(1024);
        stream.shutdown().await.unwrap();
        let error = open_stream::drive_grpc_h2_payload_stream(logical, send, response)
            .await
            .unwrap_err();
        assert!(error.contains("gRPC HTTP/2 send stream closed"), "{error}");
        connection.abort();
    })
    .await
    .expect("gRPC driver waited for the response after an upload failure");
    server.abort();
}

fn grpc_payload_test_request() -> http::Request<()> {
    http::Request::post("https://grpc.fixture.invalid/GunService/Tun")
        .body(())
        .unwrap()
}

#[test]
fn pooled_frame_keeps_storage_until_the_final_bytes_slice_drops() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Owner {
        bytes: Vec<u8>,
        drops: Arc<AtomicUsize>,
    }
    impl AsRef<[u8]> for Owner {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }
    impl AsMut<[u8]> for Owner {
        fn as_mut(&mut self) -> &mut [u8] {
            &mut self.bytes
        }
    }
    impl Drop for Owner {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }
    let drops = Arc::new(AtomicUsize::new(0));
    let mut owner = Owner {
        bytes: vec![0; 16],
        drops: drops.clone(),
    };
    owner.bytes.extend_from_slice(b"payload");
    let original = owner.bytes.as_ptr();
    let frame = grpc_hunk_from_prefixed_payload(owner, 16).unwrap();
    let tail = frame.slice(frame.len() - 7..);
    assert_eq!(tail.as_ptr(), original.wrapping_add(16));
    drop(frame);
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert_eq!(&tail[..], b"payload");
    drop(tail);
    assert_eq!(drops.load(Ordering::SeqCst), 1);
}

#[test]
fn prefixed_owned_grpc_hunk_matches_the_allocating_encoder() {
    for payload_len in [0, 1, 127, 128, 16 * 1024] {
        let payload = vec![payload_len as u8; payload_len];
        let mut owned = vec![0_u8; GRPC_HUNK_IN_PLACE_PREFIX_BYTES];
        owned.extend_from_slice(&payload);

        let actual =
            grpc_hunk_from_prefixed_payload(owned, GRPC_HUNK_IN_PLACE_PREFIX_BYTES).unwrap();
        let expected = grpc_hunk_frame(&payload).unwrap();
        assert_eq!(&actual[..], expected);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn h2_data_larger_than_the_stream_window_is_sent_incrementally() {
    const INITIAL_WINDOW_BYTES: u32 = 1024;
    const PAYLOAD_BYTES: usize = 128 * 1024;

    let payload = Bytes::from(
        (0..PAYLOAD_BYTES)
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>(),
    );
    let expected = payload.clone();
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);

    let server_task = tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .initial_window_size(INITIAL_WINDOW_BYTES)
            .handshake::<_, Bytes>(server_io)
            .await
            .unwrap();
        let (request, _) = connection.accept().await.unwrap().unwrap();
        let mut receive_task = tokio::spawn(async move {
            let mut body = request.into_body();
            let mut received = Vec::with_capacity(PAYLOAD_BYTES);
            let mut chunks = 0usize;
            let mut ended_before_payload_complete = false;

            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                chunks += 1;
                received.extend_from_slice(&chunk);
                body.flow_control().release_capacity(chunk.len()).unwrap();
                if body.is_end_stream() && received.len() < PAYLOAD_BYTES {
                    ended_before_payload_complete = true;
                }
            }

            (received, chunks, ended_before_payload_complete)
        });
        loop {
            tokio::select! {
                result = &mut receive_task => return result.unwrap(),
                accepted = connection.accept() => {
                    if accepted.is_none() {
                        return receive_task.await.unwrap();
                    }
                }
            }
        }
    });

    let (mut client, connection) = h2::client::handshake(client_io).await.unwrap();
    let connection_task = tokio::spawn(connection);
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri("https://h2.fixture.invalid/upload")
        .body(())
        .unwrap();
    let (_, mut send_stream) = client.send_request(request, false).unwrap();

    time::timeout(
        Duration::from_secs(2),
        send_h2_data_with_context(&mut send_stream, payload, true, "H2 window test"),
    )
    .await
    .expect("sending a body larger than the H2 stream window stalled")
    .unwrap();

    let (received, chunks, ended_before_payload_complete) =
        time::timeout(Duration::from_secs(2), server_task)
            .await
            .expect("server did not receive the complete H2 body")
            .unwrap();
    assert_eq!(received, expected);
    assert!(chunks > 1, "the fixture did not exercise DATA splitting");
    assert!(!ended_before_payload_complete);

    connection_task.abort();
    let _ = connection_task.await;
}

#[tokio::test(flavor = "current_thread")]
async fn h2_data_send_error_is_propagated_after_stream_reset() {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let server_task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let _ = connection.accept().await;
    });
    let (mut client, connection) = h2::client::handshake(client_io).await.unwrap();
    let connection_task = tokio::spawn(connection);
    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri("https://h2.fixture.invalid/reset")
        .body(())
        .unwrap();
    let (_, mut send_stream) = client.send_request(request, false).unwrap();
    send_stream.send_reset(h2::Reason::CANCEL);

    let error = send_h2_data_with_context(
        &mut send_stream,
        Bytes::from_static(b"payload after reset"),
        true,
        "H2 reset test",
    )
    .await
    .unwrap_err();
    assert!(
        error.contains("send H2 reset test data")
            || error.contains("reserve H2 reset test send capacity")
            || error.contains("send stream closed"),
        "unexpected reset error: {error}"
    );

    connection_task.abort();
    let _ = connection_task.await;
    server_task.abort();
    let _ = server_task.await;
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_stream_open_does_not_wait_for_response_headers_before_upload_can_continue() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (first_hunk_seen_tx, first_hunk_seen_rx) = tokio::sync::oneshot::channel();

    let server_task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        let mut body = request.into_body();
        tokio::spawn(async move {
            let first = body.data().await.unwrap().unwrap();
            body.flow_control().release_capacity(first.len()).unwrap();
            let _ = first_hunk_seen_tx.send(());
            let second = body.data().await.unwrap().unwrap();
            body.flow_control().release_capacity(second.len()).unwrap();
            let response = http::Response::builder().status(200).body(()).unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(Bytes::from(grpc_hunk_frame(b"server-data").unwrap()), true)
                .unwrap();
        });
        while connection.accept().await.is_some() {}
    });

    let request = http::Request::builder()
        .method(http::Method::POST)
        .uri("https://grpc.fixture.invalid/GunService/Tun")
        .body(())
        .unwrap();
    let opened = time::timeout(
        Duration::from_millis(200),
        open_grpc_h2_stream_on_io(client_io, request, b"protocol-header"),
    )
    .await;

    time::timeout(Duration::from_millis(200), first_hunk_seen_rx)
        .await
        .expect("server did not receive the first gRPC hunk")
        .expect("server dropped first-hunk observation");
    let (mut send_stream, mut response, connection_task) = opened.expect(
        "gRPC stream opening waited for response headers before application upload could continue"
    ).unwrap();
    send_grpc_hunk(&mut send_stream, b"application-data", false)
        .await
        .unwrap();
    let response_data = time::timeout(Duration::from_millis(200), response.next_data())
        .await
        .expect("gRPC response did not arrive after later upload")
        .unwrap()
        .unwrap();
    assert_eq!(
        response_data,
        Bytes::from(grpc_hunk_frame(b"server-data").unwrap())
    );

    connection_task.abort();
    let _ = connection_task.await;
    server_task.abort();
    let _ = server_task.await;
}

#[tokio::test(flavor = "current_thread")]
async fn grpc_response_requires_a_success_terminal_status() {
    for (status, expected_error) in [
        (Some("0"), None),
        (Some("7"), Some("reported grpc-status 7")),
        (None, Some("ended without grpc-status")),
    ] {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let response = http::Response::builder()
                .status(200)
                .version(http::Version::HTTP_2)
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, status.is_none()).unwrap();
            if let Some(status) = status {
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", status.parse().unwrap());
                send.send_trailers(trailers).unwrap();
            }
            drop(request);
            let _ = time::timeout(Duration::from_millis(200), connection.accept()).await;
        });
        let request = http::Request::builder()
            .method(http::Method::POST)
            .version(http::Version::HTTP_2)
            .uri("https://grpc.fixture.invalid/GunService/Tun")
            .body(())
            .unwrap();
        let (_, mut response, connection_task) =
            open_grpc_h2_stream_on_io(client_io, request, b"protocol-header")
                .await
                .unwrap();
        let terminal = response.next_data().await;
        match expected_error {
            Some(expected) => {
                let error = terminal.unwrap_err();
                assert!(error.contains(expected), "{error}");
            }
            None => assert!(terminal.unwrap().is_none()),
        }
        connection_task.abort();
        let _ = connection_task.await;
        server_task.abort();
        let _ = server_task.await;
    }
}

#[test]
fn gun_payload_borrows_frame_across_split_and_coalesced_messages() {
    let mut buffer = GrpcHunkReadBuffer::default();
    let frame = grpc_hunk_frame(b"first").unwrap();
    buffer.extend_from_slice(&frame[..6]);
    assert!(buffer.next_payload().unwrap().is_none());
    buffer.extend_from_slice(&frame[6..]);
    buffer.extend_from_slice(&grpc_hunk_frame(b"second").unwrap());
    let source = buffer.bytes.as_ptr_range();
    for expected in [b"first".as_slice(), b"second"] {
        let payload = buffer.next_payload().unwrap().unwrap();
        assert_eq!(payload, expected);
        assert!(source.contains(&payload.as_ptr()));
    }
    assert!(buffer.is_empty());
}

#[test]
fn pending_multi_fields_survive_append_and_drain_including_empty_fields() {
    let frame = grpc_multi_hunk_frame(&[b"one", b"", b"two"]).unwrap();
    let mut buffer = GrpcHunkReadBuffer::with_mode(GrpcMode::Multi);
    buffer.extend_from_slice(&frame);
    assert_eq!(buffer.next_payload().unwrap().unwrap(), b"one");
    assert!(!buffer.is_empty());
    let large = vec![0x55; 32 * 1024];
    buffer.extend_from_slice(&grpc_multi_hunk_frame(&[&large]).unwrap());
    let source = buffer.bytes.as_ptr_range();
    assert_eq!(buffer.next_payload().unwrap().unwrap(), b"");
    let second = buffer.next_payload().unwrap().unwrap();
    assert!(source.contains(&second.as_ptr()));
    assert_eq!(second, b"two");
    assert_eq!(buffer.next_payload().unwrap().unwrap(), large.as_slice());
    assert!(buffer.is_empty());
    buffer.extend_from_slice(&frame);
    assert_eq!(buffer.bytes.len(), frame.len());
}
