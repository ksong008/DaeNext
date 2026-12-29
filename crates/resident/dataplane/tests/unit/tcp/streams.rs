use super::*;

#[test]
fn resident_upload_relay_treats_peer_close_as_graceful_end() {
    assert!(is_graceful_stream_close_error(&std::io::Error::from(
        ErrorKind::BrokenPipe
    )));
    assert!(is_graceful_stream_close_error(&std::io::Error::from(
        ErrorKind::ConnectionReset
    )));
    assert!(is_graceful_stream_close_error(&std::io::Error::from(
        ErrorKind::ConnectionAborted
    )));
    assert!(!is_graceful_stream_close_error(&std::io::Error::from(
        ErrorKind::TimedOut
    )));
    assert!(is_graceful_tls_plain_close_error(&std::io::Error::new(
        ErrorKind::UnexpectedEof,
        "peer closed connection without sending TLS close_notify",
    )));
    assert!(!is_graceful_tls_plain_close_error(&std::io::Error::from(
        ErrorKind::UnexpectedEof,
    )));
}

#[test]
fn vless_websocket_tls_close_error_is_graceful_only_after_response_progress() {
    let missing_notify = || {
        std::io::Error::new(
            ErrorKind::UnexpectedEof,
            "peer closed connection without sending TLS close_notify",
        )
    };
    assert!(!is_graceful_vless_response_tls_plain_close_error(
        &missing_notify(),
        &RelayStats::default(),
    ));

    let stripped = RelayStats {
        response_header_stripped: true,
        ..RelayStats::default()
    };
    assert!(is_graceful_vless_response_tls_plain_close_error(
        &missing_notify(),
        &stripped,
    ));

    let downloaded = RelayStats {
        proxy_to_client: 1,
        ..RelayStats::default()
    };
    assert!(is_graceful_vless_response_tls_plain_close_error(
        &missing_notify(),
        &downloaded,
    ));
    assert!(!is_graceful_vless_response_tls_plain_close_error(
        &std::io::Error::new(ErrorKind::InvalidData, "cannot decrypt peer's message"),
        &downloaded,
    ));
}

#[test]
fn resident_tcp_probe_http_request_uses_configured_method_path_and_host() {
    let request = String::from_utf8(resident_tcp_probe_http_request(
        "HEAD",
        "/generate_204",
        "check.fixture.invalid",
    ))
    .unwrap();
    assert!(request.starts_with("HEAD /generate_204 HTTP/1.1\r\n"));
    assert!(request.contains("Host: check.fixture.invalid\r\n"));
    assert!(request.contains("Connection: close\r\n"));
}

#[test]
fn resident_tcp_probe_status_matches_compatible_http_check_rules() {
    assert!(resident_tcp_probe_status_ok("/generate_204", 204));
    assert!(!resident_tcp_probe_status_ok("/generate_204", 200));
    assert!(resident_tcp_probe_status_ok("/", 204));
    for status in [302, 403, 404, 405, 407, 429] {
        assert!(!resident_tcp_probe_status_ok("/", status));
    }
    assert!(!resident_tcp_probe_status_ok("/generate_204?t=42", 200));
    assert!(resident_tcp_probe_status_ok("/generate_204?t=42", 204));
    assert!(!resident_tcp_probe_status_ok("/", 500));
}

#[test]
fn tcp_route_chosen_event_exposes_route_decision_fields() {
    let route = flow_route_selection();
    let selection = TcpSelection::Direct(TcpDirectSelection { route, mptcp: true });
    let sniff = TcpSniffReport {
        payload: Vec::new(),
        domain: FLOW_SNIFFED_DOMAIN.to_owned(),
        error: None,
    };
    let peer = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100).into();
    let original_dst = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443).into();

    let event = tcp_route_chosen_event(peer, original_dst, &selection, &sniff, "domain");

    assert_eq!(event["event"], TCP_ROUTE_CHOSEN_EVENT);
    assert_eq!(event["dial_mode"], "domain");
    assert_eq!(event["outbound_kind"], TCP_OUTBOUND_KIND_DIRECT);
    assert_eq!(event["mptcp"], true);
    assert_eq!(event["initial_outbound"], FLOW_INITIAL_OUTBOUND);
    assert_eq!(event["final_outbound"], FLOW_FINAL_OUTBOUND);
    assert_eq!(event["final_mark"], FLOW_FINAL_MARK);
    assert_eq!(event["dial_target"], FLOW_DIAL_TARGET);
    assert_eq!(event["network"], resident_tcp_network_name(original_dst));
    assert_eq!(event["outbound"], TCP_OUTBOUND_KIND_DIRECT);
    assert_eq!(event["policy"], TCP_FIXED_POLICY);
    assert_eq!(event["dialer"], TCP_DIRECT_DIALER);
    assert_eq!(event["sniffed"], FLOW_SNIFFED_DOMAIN);
    assert_eq!(event["pid"], FLOW_PID);
    assert_eq!(event["dscp"], FLOW_DSCP);
    assert_eq!(event["pname"], FLOW_PROCESS);
    assert_eq!(event["mac"], FLOW_MAC);

    let v6_original_dst =
        SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 20), 443, 0, 0).into();
    let v6_event = tcp_route_chosen_event(
        SocketAddrV6::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10), 43100, 0, 0).into(),
        v6_original_dst,
        &selection,
        &sniff,
        "domain",
    );
    assert_eq!(
        v6_event["network"],
        resident_tcp_network_name(v6_original_dst)
    );
    assert_ne!(event["network"], v6_event["network"]);
}

#[test]
fn tcp_route_log_fields_use_generic_network_for_unparseable_destination() {
    let route = flow_route_selection();
    let mut event = json!({
        "original_dst": "unparseable-destination",
        "sniffed_domain": FLOW_SNIFFED_DOMAIN,
    });

    append_tcp_route_log_fields(&mut event, &route, FLOW_OUTBOUND, FLOW_POLICY, FLOW_DIALER);

    assert_eq!(event["network"], "tcp");
    assert_eq!(event["outbound"], FLOW_OUTBOUND);
    assert_eq!(event["policy"], FLOW_POLICY);
    assert_eq!(event["dialer"], FLOW_DIALER);
}

#[tokio::test(flavor = "current_thread")]
async fn resident_tcp_handler_join_uses_short_grace_after_exchange_failure() {
    let mut handle = tokio::spawn(async { std::future::pending::<Result<Value, String>>().await });
    let started = Instant::now();
    let err =
        join_resident_tcp_handler_after_exchange_async(&mut handle, Duration::from_secs(30), true)
            .await
            .unwrap_err();

    assert!(err.contains("timeout after exchange failure"));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "failed TCP probe waited too long for handler cleanup: {:?}",
        started.elapsed()
    );
    assert!(handle.is_finished());
}

#[test]
fn simple_obfs_http_status_accepts_ok_or_switching_protocols() {
    assert!(validate_simple_obfs_http_response_status(b"HTTP/1.1 200 OK\r\n\r\n").is_ok());
    assert!(
        validate_simple_obfs_http_response_status(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            .is_ok()
    );
    assert!(validate_simple_obfs_http_response_status(b"HTTP/1.1 404 Not Found\r\n\r\n").is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn shadowsocksr_relay_uploads_before_obfs_response_header() {
    const CIPHER: &str = "aes-128-cfb";
    const PASSWORD: &str = "fixture-password";
    const TARGET: &str = "198.51.100.2:5203";
    const UPLOAD: &[u8] = b"application-data-before-response";
    const DOWNLOAD: &[u8] = b"response-after-application-data";

    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut proxy = TokioTcpStream::connect(endpoint).await.unwrap();
    let (request, mut encoder) = shadowsocksr_http_simple_origin_request(
        CIPHER,
        PASSWORD,
        TARGET,
        &[],
        "front.fixture.invalid",
        endpoint.port(),
        [0x45; 16],
    )
    .unwrap();
    proxy.write_all(&request).await.unwrap();
    proxy.flush().await.unwrap();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (_, mut encrypted_upload) = read_http_head_and_leftover_from_async_stream(&mut stream)
            .await
            .unwrap();
        while encrypted_upload.len() < UPLOAD.len() {
            let mut buffer = [0_u8; 256];
            let read = stream.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0, "SSR upload closed before application data");
            encrypted_upload.extend_from_slice(&buffer[..read]);
        }

        let mut response_encoder =
            ShadowsocksRStreamEncoder::new(CIPHER, PASSWORD, [0x95; 16]).unwrap();
        let encrypted_download = response_encoder.encode(DOWNLOAD).unwrap();
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        stream.write_all(&encrypted_download).await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let (mut application, mut relay_side) = tokio::io::duplex(4096);
    let stop = ResidentStopSignal::shared();
    let metrics = ResidentDataplaneMetrics::default();
    let mut decoder = ShadowsocksRStreamDecoder::new(CIPHER, PASSWORD).unwrap();
    let relay = tokio::spawn(async move {
        relay_tcp_shadowsocksr_stream_async(
            &mut relay_side,
            &mut proxy,
            stop,
            &metrics,
            &mut encoder,
            &mut decoder,
        )
        .await
    });

    application.write_all(UPLOAD).await.unwrap();
    let mut response = vec![0_u8; DOWNLOAD.len()];
    time::timeout(
        Duration::from_secs(1),
        application.read_exact(&mut response),
    )
    .await
    .expect("SSR relay deadlocked before the obfs response")
    .unwrap();
    assert_eq!(response, DOWNLOAD);

    server.await.unwrap();
    let stats = time::timeout(Duration::from_secs(1), relay)
        .await
        .expect("SSR relay did not finish")
        .unwrap()
        .unwrap();
    assert_eq!(stats.client_to_direct, UPLOAD.len());
    assert_eq!(stats.direct_to_client, DOWNLOAD.len());
}

#[tokio::test(flavor = "current_thread")]
async fn simple_obfs_tls_app_data_reader_unwraps_followup_frames() {
    let frame = simple_obfs_tls_application_data_frame(b"tail").unwrap();
    let mut stream = TestAsyncRead::new(frame);
    let mut reader = AsyncSimpleObfsTlsAppDataReader::new(b"head".to_vec(), &mut stream);
    let mut out = [0_u8; 8];
    reader.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"headtail");
}

#[tokio::test(flavor = "current_thread")]
async fn prefixed_stream_drains_prefix_then_stream() {
    let mut stream = TestAsyncRead::new(b"tail".to_vec());
    let mut reader = AsyncPrefixedStream::new(b"head".to_vec(), &mut stream);
    let mut out = [0_u8; 8];
    reader.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"headtail");
}
