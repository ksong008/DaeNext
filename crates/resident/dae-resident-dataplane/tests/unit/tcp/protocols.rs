use super::*;

#[test]
fn xhttp_h2_uri_uses_path_session_placement() {
    let mut proxy = dummy_proxy_plan();
    proxy.net = "xhttp".to_owned();
    proxy.server_name = "tls.name.invalid".to_owned();
    proxy.stream_host = "edge.transport.invalid".to_owned();
    proxy.stream_path = "/resource?ed=2048".to_owned();

    assert_eq!(
        xhttp_uri(&proxy, &xhttp_session_path_suffix("session-id", None)),
        "https://edge.transport.invalid/resource/session-id?ed=2048"
    );
    assert_eq!(
        xhttp_uri(&proxy, &xhttp_session_path_suffix("session-id", Some(7))),
        "https://edge.transport.invalid/resource/session-id/7?ed=2048"
    );
}

#[test]
fn xhttp_h2_request_uses_default_referer_padding() {
    let mut proxy = dummy_proxy_plan();
    proxy.net = "xhttp".to_owned();
    proxy.server_name = "tls.name.invalid".to_owned();
    proxy.stream_host = "edge.transport.invalid".to_owned();
    proxy.stream_path = "/resource?ed=2048".to_owned();

    let request = xhttp_h2_request(
        http::Method::GET,
        &proxy,
        &xhttp_session_path_suffix("session-id", None),
        false,
    )
    .unwrap();
    assert_eq!(
        request.uri().to_string(),
        "https://edge.transport.invalid/resource/session-id?ed=2048"
    );
    let referer = request
        .headers()
        .get(http::header::REFERER)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(referer.starts_with("https://edge.transport.invalid/resource/?x_padding="));
    let padding = referer.split_once("x_padding=").unwrap().1;
    assert!((100..=1000).contains(&padding.len()));
    assert!(padding.bytes().all(|byte| byte == b'X'));
}

#[test]
fn xhttp_h1_request_uses_official_packet_up_shape() {
    let mut proxy = dummy_proxy_plan();
    proxy.net = "xhttp".to_owned();
    proxy.server_name = "tls.name.invalid".to_owned();
    proxy.stream_host = "edge.transport.invalid".to_owned();
    proxy.stream_path = "/resource?ed=2048".to_owned();
    let payload = Bytes::from_static(b"hello");

    let request = xhttp_h1_request_bytes(
        http::Method::POST,
        &proxy,
        &xhttp_session_path_suffix("session-id", Some(7)),
        Some(&payload),
    );
    let request = String::from_utf8(request).unwrap();

    assert!(request.starts_with("POST /resource/session-id/7?ed=2048 HTTP/1.1\r\n"));
    assert!(request.contains("Host: edge.transport.invalid\r\n"));
    assert!(request.contains("content-type: application/grpc\r\n"));
    assert!(request.contains("Content-Length: 5\r\n"));
    assert!(request.contains("Connection: keep-alive\r\n"));
    assert!(request.ends_with("\r\n\r\nhello"));
    let referer = request
        .lines()
        .find_map(|line| {
            line.strip_prefix("Referer: ")
                .or_else(|| line.strip_prefix("referer: "))
        })
        .unwrap();
    assert!(referer.starts_with("https://edge.transport.invalid/resource/?x_padding="));
    let padding = referer.split_once("x_padding=").unwrap().1;
    assert!((100..=1000).contains(&padding.len()));
    assert!(padding.bytes().all(|byte| byte == b'X'));
}

#[test]
fn runtime_generation_is_bound_without_mutating_xmux_configuration() {
    let mut proxy = dummy_proxy_plan();
    proxy.xhttp_xmux = Some(ResidentXhttpXmuxPlan::official_default());
    proxy.xhttp_download = Some(ResidentXhttpEndpointPlan::from_proxy(&proxy));
    proxy.materialize_execution();

    let binding = ResidentProxyBinding::resident(
        Arc::new(proxy),
        dae_runtime_control::OwnerGeneration::new(73),
    )
    .unwrap();

    assert_eq!(binding.runtime_generation().get(), 73);
    assert_eq!(
        binding
            .plan()
            .xhttp_xmux
            .as_ref()
            .unwrap()
            .runtime_generation,
        0
    );
    assert_eq!(
        binding
            .plan()
            .xhttp_download
            .as_ref()
            .unwrap()
            .xmux
            .as_ref()
            .unwrap()
            .runtime_generation,
        0
    );
}

#[test]
fn grpc_h2_request_declares_identity_encoding() {
    let mut proxy = dummy_proxy_plan();
    proxy.server_name = "tls.name.invalid".to_owned();
    proxy.stream_host = "edge.transport.invalid".to_owned();
    proxy.stream_path = "GunService".to_owned();

    let request = grpc_h2_request(&proxy).unwrap();

    assert_eq!(request.version(), http::Version::HTTP_2);
    assert_eq!(
        request.uri().to_string(),
        "https://edge.transport.invalid/GunService/Tun"
    );
    assert_eq!(
        request.headers().get(http::header::CONTENT_TYPE).unwrap(),
        GRPC_CONTENT_TYPE_APPLICATION
    );
    assert_eq!(
        request.headers().get(GRPC_TE_HEADER).unwrap(),
        GRPC_TE_TRAILERS
    );
    assert_eq!(
        request.headers().get(GRPC_ENCODING_HEADER).unwrap(),
        GRPC_IDENTITY_ENCODING
    );
    assert_eq!(
        request.headers().get(GRPC_ACCEPT_ENCODING_HEADER).unwrap(),
        GRPC_IDENTITY_ENCODING
    );
}

#[test]
fn grpc_multi_request_uses_independent_authority_and_tun_multi_path() {
    let mut proxy = dummy_proxy_plan();
    proxy.server_host = "dial.invalid".to_owned();
    proxy.server_name = "sni.invalid".to_owned();
    proxy.stream_host = "authority.invalid:8443".to_owned();
    proxy.stream_path = "/my/sample/path/tun|multi".to_owned();
    proxy.grpc_mode = GrpcMode::Multi;

    let request = grpc_h2_request(&proxy).unwrap();

    assert_eq!(
        request.uri().to_string(),
        "https://authority.invalid:8443/my/sample/path/multi"
    );
    assert_eq!(request.uri().authority().unwrap(), "authority.invalid:8443");
}

#[test]
fn grpc_multi_read_buffer_preserves_official_repeated_payload_boundaries_across_data_splits() {
    let frame = grpc_multi_hunk_frame(&[b"one", b"two"]).unwrap();
    let mut buffer = GrpcHunkReadBuffer::with_mode(GrpcMode::Multi);
    buffer.extend_from_slice(&frame[..7]);
    assert!(buffer.pop_payload().unwrap().is_none());
    buffer.extend_from_slice(&frame[7..]);
    assert_eq!(buffer.pop_payload().unwrap().unwrap(), b"one");
    assert!(!buffer.is_empty());
    assert_eq!(buffer.pop_payload().unwrap().unwrap(), b"two");
    assert!(buffer.is_empty());
}

#[test]
fn grpc_multi_read_buffer_does_not_coalesce_large_repeated_payloads() {
    let first = vec![0x11; 96 * 1024];
    let second = vec![0x22; 96 * 1024];
    let frame = grpc_multi_hunk_frame(&[&first, &second]).unwrap();
    let mut buffer = GrpcHunkReadBuffer::with_mode(GrpcMode::Multi);
    buffer.extend_from_slice(&frame);

    assert_eq!(buffer.pop_payload().unwrap().unwrap(), first);
    assert_eq!(buffer.pop_payload().unwrap().unwrap(), second);
    assert!(buffer.is_empty());
}

#[test]
fn grpc_hunk_read_buffer_rejects_compressed_frames() {
    let mut buffer = GrpcHunkReadBuffer::default();
    buffer.extend_from_slice(&[1, 0, 0, 0, 0]);

    let err = buffer.pop_payload().unwrap_err();

    assert!(err.contains("compressed gRPC hunk"));
}

#[test]
fn grpc_hunk_read_buffer_rejects_oversized_message_before_buffering_payload() {
    let mut buffer = GrpcHunkReadBuffer::default();
    let oversized = RESIDENT_WEBSOCKET_MAX_MESSAGE_BYTES as u32 + 1;
    let mut header = vec![0];
    header.extend_from_slice(&oversized.to_be_bytes());
    buffer.extend_from_slice(&header);

    let err = buffer.pop_payload().unwrap_err();
    assert!(err.contains("gRPC hunk exceeds"));
}

#[test]
fn resident_vless_response_stripper_handles_split_header() {
    let mut stripper = VlessResponseStripper::default();
    assert!(stripper.consume(&[0]).unwrap().is_empty());
    assert!(stripper.consume(&[3, b'a']).unwrap().is_empty());
    assert_eq!(&*stripper.consume(b"bcOK").unwrap(), b"OK");
    assert!(stripper.done);
    assert_eq!(&*stripper.consume(b"NEXT").unwrap(), b"NEXT");
}

#[test]
fn resident_vless_response_stripper_borrows_payload_after_coalesced_header() {
    let mut stripper = VlessResponseStripper::default();
    let response = [VLESS_RESPONSE_VERSION, 0, b'o', b'k'];
    let payload = stripper.consume(&response).unwrap();
    assert!(matches!(
        &payload,
        std::borrow::Cow::Borrowed(bytes) if *bytes == b"ok"
    ));
    assert!(stripper.done);
    assert!(stripper.header.is_empty());
}

#[tokio::test]
#[cfg(not(feature = "test-anytls-legacy-frame-reader"))]
async fn resident_anytls_reused_frame_buffer_keeps_back_to_back_boundaries() {
    let first =
        dae_outbound::anytls::link::frame(dae_outbound::anytls::contract::CMD_PSH, 7, b"first")
            .unwrap();
    let second =
        dae_outbound::anytls::link::frame(dae_outbound::anytls::contract::CMD_PSH, 9, b"second")
            .unwrap();
    let (mut writer, mut reader) = tokio::io::duplex(first.len() + second.len() + 1);
    writer.write_all(&first).await.unwrap();
    writer.write_all(&second).await.unwrap();

    let mut frames = AnyTlsFrameReader::default();
    let mut data = bytes::BytesMut::with_capacity(16 * 1024);
    let (cmd, sid) = frames.read_into(&mut reader, &mut data).await.unwrap();
    assert_eq!((cmd, sid), (dae_outbound::anytls::contract::CMD_PSH, 7));
    assert_eq!(&data[..], b"first");
    assert!(frames.buffered_len() >= second.len());
    let (cmd, sid) = frames.read_into(&mut reader, &mut data).await.unwrap();
    assert_eq!((cmd, sid), (dae_outbound::anytls::contract::CMD_PSH, 9));
    assert_eq!(&data[..], b"second");
}

#[tokio::test]
#[cfg(not(feature = "test-anytls-legacy-frame-reader"))]
async fn resident_anytls_frame_reader_keeps_idle_control_after_active_fin() {
    let fin =
        dae_outbound::anytls::link::frame(dae_outbound::anytls::contract::CMD_FIN, 7, &[]).unwrap();
    let heartbeat = dae_outbound::anytls::link::frame(
        dae_outbound::anytls::contract::CMD_HEART_REQUEST,
        0,
        &[],
    )
    .unwrap();
    let (mut writer, mut reader) = tokio::io::duplex(fin.len() + heartbeat.len() + 1);
    writer.write_all(&fin).await.unwrap();
    writer.write_all(&heartbeat).await.unwrap();

    let mut frames = AnyTlsFrameReader::default();
    let active_fin = frames.read_frame(&mut reader).await.unwrap();
    assert_eq!(
        (active_fin.cmd, active_fin.sid),
        (dae_outbound::anytls::contract::CMD_FIN, 7)
    );
    assert!(active_fin.data.is_empty());
    assert!(frames.buffered_len() >= heartbeat.len());

    let idle_heartbeat = frames.read_frame(&mut reader).await.unwrap();
    assert_eq!(
        (idle_heartbeat.cmd, idle_heartbeat.sid),
        (dae_outbound::anytls::contract::CMD_HEART_REQUEST, 0)
    );
    assert!(idle_heartbeat.data.is_empty());
}

#[tokio::test]
async fn resident_anytls_frame_reader_handles_split_header_payload_and_next_frame() {
    let first = dae_outbound::anytls::link::frame(
        dae_outbound::anytls::contract::CMD_PSH,
        11,
        b"payload split across reads",
    )
    .unwrap();
    let second =
        dae_outbound::anytls::link::frame(dae_outbound::anytls::contract::CMD_FIN, 11, &[])
            .unwrap();
    let mut wire = first.clone();
    wire.extend_from_slice(&second);
    let mut reader = ChunkedAsyncRead::new(wire, 2);
    let mut frames = AnyTlsFrameReader::default();
    let mut data = bytes::BytesMut::new();

    let (cmd, sid) = frames.read_into(&mut reader, &mut data).await.unwrap();
    assert_eq!((cmd, sid), (dae_outbound::anytls::contract::CMD_PSH, 11));
    assert_eq!(&data[..], b"payload split across reads");
    let (cmd, sid) = frames.read_into(&mut reader, &mut data).await.unwrap();
    assert_eq!((cmd, sid), (dae_outbound::anytls::contract::CMD_FIN, 11));
    assert!(data.is_empty());
}

#[tokio::test]
async fn resident_anytls_frame_reader_rejects_truncated_header_and_payload() {
    let mut header = vec![dae_outbound::anytls::contract::CMD_PSH, 0, 0, 0];
    let mut reader = ChunkedAsyncRead::new(header.split_off(0), 1);
    let mut frames = AnyTlsFrameReader::default();
    assert!(
        frames
            .read_frame(&mut reader)
            .await
            .unwrap_err()
            .contains("early eof")
    );

    let mut truncated =
        dae_outbound::anytls::link::frame(dae_outbound::anytls::contract::CMD_PSH, 3, b"payload")
            .unwrap();
    truncated.pop();
    let mut reader = ChunkedAsyncRead::new(truncated, 3);
    let mut frames = AnyTlsFrameReader::default();
    assert!(
        frames
            .read_frame(&mut reader)
            .await
            .unwrap_err()
            .contains("early eof")
    );
}
