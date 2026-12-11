use super::*;
use crate::plan::resident_tcp_check_network_type;
use dae_outbound::{
    NetworkType,
    shared_transport::{GrpcMode, grpc_multi_hunk_frame},
};
use serde_json::json;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::path::Path;

const FLOW_DIAL_TARGET: &str = "flow-dial-target";
const FLOW_OUTBOUND: &str = "flow-outbound";
const FLOW_POLICY: &str = "fixed";
const FLOW_DIALER: &str = "flow-dialer";
const FLOW_PROCESS: &str = "flow-process";
const FLOW_MAC: &str = "flow-mac";
const FLOW_SNIFFED_DOMAIN: &str = "flow-sniffed-domain";
const FLOW_INITIAL_OUTBOUND: u8 = 7;
const FLOW_FINAL_OUTBOUND: u8 = 9;
const FLOW_FINAL_MARK: u32 = 0x55;
const FLOW_PID: u32 = 1;
const FLOW_DSCP: u8 = 2;

#[test]
fn accepted_ipv4_mapped_tcp_endpoints_use_the_ipv4_health_dimension() {
    let ipv4 = Ipv4Addr::new(198, 51, 100, 20);
    let mapped = SocketAddrV6::new(ipv4.to_ipv6_mapped(), 443, 0, 0).into();
    let expected = SocketAddrV4::new(ipv4, 443).into();

    let normalized = resident_tcp_accepted_endpoint(mapped);

    assert_eq!(normalized, expected);
    assert_eq!(
        resident_tcp_check_network_type(normalized.ip()),
        NetworkType::TCP4
    );
    assert_eq!(resident_tcp_network_name(normalized), "tcp4");
}

fn flow_route_selection() -> TcpRouteSelection {
    TcpRouteSelection {
        initial_outbound: FLOW_INITIAL_OUTBOUND,
        final_outbound: FLOW_FINAL_OUTBOUND,
        final_mark: FLOW_FINAL_MARK,
        userspace_route_executed: true,
        userspace_route_must: false,
        dial_target: FLOW_DIAL_TARGET.to_owned(),
        dial_ip: false,
        log_metadata: TcpRoutingLogMetadata {
            pid: FLOW_PID,
            dscp: FLOW_DSCP,
            pname: FLOW_PROCESS.to_owned(),
            mac: FLOW_MAC.to_owned(),
        },
    }
}

struct TestAsyncRead {
    bytes: Vec<u8>,
    offset: usize,
}

struct ChunkedAsyncRead {
    bytes: Vec<u8>,
    offset: usize,
    chunk_size: usize,
}

impl ChunkedAsyncRead {
    fn new(bytes: Vec<u8>, chunk_size: usize) -> Self {
        Self {
            bytes,
            offset: 0,
            chunk_size,
        }
    }
}

impl AsyncRead for ChunkedAsyncRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset == self.bytes.len() {
            return Poll::Ready(Ok(()));
        }
        let amount = self
            .bytes
            .len()
            .saturating_sub(self.offset)
            .min(self.chunk_size.max(1))
            .min(buf.remaining());
        buf.put_slice(&self.bytes[self.offset..self.offset + amount]);
        self.offset += amount;
        Poll::Ready(Ok(()))
    }
}

impl TestAsyncRead {
    fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, offset: 0 }
    }
}

impl AsyncRead for TestAsyncRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.offset >= self.bytes.len() {
            return Poll::Ready(Ok(()));
        }
        let remaining = &self.bytes[self.offset..];
        let len = remaining.len().min(buf.remaining());
        buf.put_slice(&remaining[..len]);
        self.offset += len;
        Poll::Ready(Ok(()))
    }
}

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
    assert!(resident_tcp_probe_status_ok("/", 404));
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

#[derive(Default)]
struct NonVectoredCountingWriter {
    bytes: Vec<u8>,
    writes: usize,
}

#[derive(Default)]
struct PartialVectoredWriter {
    bytes: Vec<u8>,
    max_write: usize,
    vectored_calls: usize,
    flushes: usize,
}

impl AsyncWrite for PartialVectoredWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let amount = buffer.len().min(self.max_write.max(1));
        self.bytes.extend_from_slice(&buffer[..amount]);
        Poll::Ready(Ok(amount))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffers: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.vectored_calls += 1;
        let mut remaining = self.max_write.max(1);
        let mut written = 0;
        for buffer in buffers {
            let amount = buffer.len().min(remaining);
            self.bytes.extend_from_slice(&buffer[..amount]);
            written += amount;
            remaining -= amount;
            if remaining == 0 {
                break;
            }
        }
        Poll::Ready(Ok(written))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for NonVectoredCountingWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.writes += 1;
        self.bytes.extend_from_slice(buffer);
        Poll::Ready(Ok(buffer.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        _context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn resident_non_vectored_header_payload_uses_one_contiguous_write() {
    let mut writer = NonVectoredCountingWriter::default();

    write_all_vectored_header_payload(&mut writer, b"header", b"payload")
        .await
        .unwrap();

    assert_eq!(writer.writes, 1);
    assert_eq!(writer.bytes, b"headerpayload");
}

#[tokio::test]
async fn resident_vectored_header_payload_preserves_partial_remainder() {
    let mut writer = PartialVectoredWriter {
        max_write: 3,
        ..Default::default()
    };

    write_all_vectored_header_payload(&mut writer, b"header", b"payload")
        .await
        .unwrap();

    assert_eq!(writer.bytes, b"headerpayload");
    assert_eq!(writer.vectored_calls, 2);
    assert_eq!(writer.flushes, 0);
}

#[test]
fn resident_websocket_decoder_treats_close_frame_as_eof() {
    let mut decoder = WebSocketBinaryFrameDecoder::default();
    let frames = decoder
        .push(&[0x82, 0x03, b'o', b'n', b'e', 0x88, 0x00])
        .unwrap();
    assert_eq!(frames, vec![b"one".to_vec()]);
    assert!(decoder.is_closed());
    let responses = decoder.take_control_responses();
    assert_eq!(responses.len(), 1);
    assert_eq!(
        decode_client_websocket_control_frame(&responses[0]),
        (8, Vec::new())
    );
    assert!(
        decoder
            .push(&[0x82, 0x03, b't', b'w', b'o'])
            .unwrap()
            .is_empty()
    );
}

#[test]
fn resident_websocket_decoder_reassembles_fragmented_binary_messages() {
    let mut decoder = WebSocketBinaryFrameDecoder::default();

    assert!(
        decoder
            .push(&[0x02, 0x03, b'o', b'n', b'e'])
            .unwrap()
            .is_empty()
    );
    assert!(
        decoder
            .push(&[0x00, 0x03, b't', b'w', b'o'])
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        decoder
            .push(&[0x80, 0x05, b't', b'h', b'r', b'e', b'e'])
            .unwrap(),
        vec![b"onetwothree".to_vec()]
    );
}

#[test]
fn resident_websocket_decoder_accepts_control_frames_between_fragments() {
    let mut decoder = WebSocketBinaryFrameDecoder::default();

    assert!(
        decoder
            .push(&[0x02, 0x03, b'o', b'n', b'e'])
            .unwrap()
            .is_empty()
    );
    assert!(
        decoder
            .push(&[0x89, 0x04, b'p', b'i', b'n', b'g'])
            .unwrap()
            .is_empty()
    );
    assert!(
        decoder
            .push(&[0x8a, 0x04, b'p', b'o', b'n', b'g'])
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        decoder.push(&[0x80, 0x03, b't', b'w', b'o']).unwrap(),
        vec![b"onetwo".to_vec()]
    );
    let responses = decoder.take_control_responses();
    assert_eq!(responses.len(), 1);
    assert_eq!(
        decode_client_websocket_control_frame(&responses[0]),
        (10, b"ping".to_vec())
    );
}

#[test]
fn resident_websocket_decoder_borrows_complete_messages_and_processes_control_frames() {
    let mut decoder = WebSocketBinaryFrameDecoder::default();
    decoder
        .extend(&[
            0x82, 0x03, b'o', b'n', b'e', 0x89, 0x04, b'p', b'i', b'n', b'g', 0x82, 0x03, b't',
            b'w', b'o',
        ])
        .unwrap();
    assert_eq!(decoder.next_message().unwrap(), Some(b"one".as_slice()));
    assert_eq!(decoder.next_message().unwrap(), Some(b"two".as_slice()));
    assert_eq!(decoder.next_message().unwrap(), None);
    let responses = decoder.take_control_responses();
    assert_eq!(responses.len(), 1);
    assert_eq!(
        decode_client_websocket_control_frame(&responses[0]),
        (10, b"ping".to_vec())
    );
}

#[test]
fn resident_websocket_decoder_accepts_bounded_64_bit_payload_length() {
    let payload = vec![0x5a; u16::MAX as usize + 1];
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.extend_from_slice(&[0x82, 0x7f]);
    frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    frame.extend_from_slice(&payload);

    let mut decoder = WebSocketBinaryFrameDecoder::default();
    assert_eq!(decoder.push(&frame).unwrap(), vec![payload]);
}

#[test]
fn resident_websocket_decoder_rejects_invalid_fragment_state_and_oversize() {
    let mut decoder = WebSocketBinaryFrameDecoder::default();
    assert!(
        decoder
            .push(&[0x80, 0x01, b'x'])
            .unwrap_err()
            .contains("continuation without")
    );

    let mut decoder = WebSocketBinaryFrameDecoder::default();
    decoder.push(&[0x02, 0x01, b'a']).unwrap();
    assert!(
        decoder
            .push(&[0x82, 0x01, b'b'])
            .unwrap_err()
            .contains("before fragmented message completed")
    );

    let mut decoder = WebSocketBinaryFrameDecoder::default();
    assert!(
        decoder
            .push(&[0x09, 0x00])
            .unwrap_err()
            .contains("invalid websocket control frame")
    );

    let oversized = RESIDENT_WEBSOCKET_MAX_MESSAGE_BYTES as u64 + 1;
    let mut frame = vec![0x82, 0x7f];
    frame.extend_from_slice(&oversized.to_be_bytes());
    let mut decoder = WebSocketBinaryFrameDecoder::default();
    assert!(decoder.push(&frame).unwrap_err().contains("frame exceeds"));
}

#[tokio::test(flavor = "current_thread")]
async fn async_websocket_payload_reader_writes_pong_and_delivers_binary_data() {
    let (mut client, mut server) = tokio::io::duplex(1024);
    let server_task = tokio::spawn(async move {
        server
            .write_all(&[0x89, 0x04, b'p', b'i', b'n', b'g'])
            .await
            .unwrap();
        let mut pong = [0_u8; 10];
        server.read_exact(&mut pong).await.unwrap();
        server
            .write_all(&[0x02, 0x03, b'o', b'n', b'e', 0x80, 0x03, b't', b'w', b'o'])
            .await
            .unwrap();
        pong
    });

    let mut state = AsyncWebSocketPayloadState::default();
    let mut reader = AsyncWebSocketPayloadReader::new(&mut client, &mut state);
    let mut payload = [0_u8; 6];
    reader.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"onetwo");

    let pong = server_task.await.unwrap();
    assert_eq!(
        decode_client_websocket_control_frame(&pong),
        (10, b"ping".to_vec())
    );
}

#[tokio::test(flavor = "current_thread")]
async fn websocket_control_channel_backpressures_reader_at_capacity() {
    let (mut client, mut server) = tokio::io::duplex(1024);
    server
        .write_all(&[
            0x89, 0x03, b'o', b'n', b'e', 0x89, 0x03, b't', b'w', b'o', 0x82, 0x04, b'd', b'a',
            b't', b'a',
        ])
        .await
        .unwrap();
    let (control_tx, mut control_rx) = tokio::sync::mpsc::channel(1);
    let mut state = AsyncWebSocketPayloadChannelState::new(control_tx);
    let mut reader = AsyncWebSocketPayloadChannelReader::new(&mut client, &mut state);
    let mut payload = [0_u8; 4];

    assert!(
        time::timeout(Duration::from_millis(20), reader.read_exact(&mut payload))
            .await
            .is_err(),
        "reader consumed data while the bounded control channel was full"
    );
    let first = control_rx.recv().await.expect("first queued pong");
    assert_eq!(
        decode_client_websocket_control_frame(&first),
        (10, b"one".to_vec())
    );

    time::timeout(Duration::from_secs(1), reader.read_exact(&mut payload))
        .await
        .expect("reader did not resume after control capacity became available")
        .unwrap();
    assert_eq!(&payload, b"data");
    let second = control_rx.recv().await.expect("second queued pong");
    assert_eq!(
        decode_client_websocket_control_frame(&second),
        (10, b"two".to_vec())
    );
}

fn decode_client_websocket_control_frame(frame: &[u8]) -> (u8, Vec<u8>) {
    assert!(frame.len() >= 6);
    assert_ne!(frame[0] & 0x80, 0);
    assert_ne!(frame[1] & 0x80, 0);
    let opcode = frame[0] & 0x0f;
    let payload_len = (frame[1] & 0x7f) as usize;
    assert_eq!(frame.len(), 6 + payload_len);
    let mask = [frame[2], frame[3], frame[4], frame[5]];
    let payload = frame[6..]
        .iter()
        .enumerate()
        .map(|(index, byte)| byte ^ mask[index % mask.len()])
        .collect();
    (opcode, payload)
}

#[test]
fn proxy_failure_event_carries_relay_diagnostics() {
    let mut proxy = dummy_proxy_plan();
    proxy.materialize_execution();
    let proxy = Arc::new(proxy);
    let binding = ResidentProxyBinding::configuration(Arc::clone(&proxy)).unwrap();
    let selection = TcpProxySelection {
        mptcp: false,
        route: TcpRouteSelection {
            initial_outbound: 7,
            final_outbound: 7,
            final_mark: 0x55,
            userspace_route_executed: true,
            userspace_route_must: false,
            dial_target: FLOW_DIAL_TARGET.to_owned(),
            dial_ip: false,
            log_metadata: TcpRoutingLogMetadata {
                pid: 1,
                dscp: 2,
                pname: FLOW_PROCESS.to_owned(),
                mac: FLOW_MAC.to_owned(),
            },
        },
        proxy: binding,
    };
    let sniff = TcpSniffReport {
        payload: Vec::new(),
        domain: FLOW_SNIFFED_DOMAIN.to_owned(),
        error: None,
    };
    let stats = RelayStats {
        client_to_proxy: 128,
        proxy_to_client: 64,
        response_header_stripped: true,
        vision_unpadding_blocks: 2,
        ..RelayStats::default()
    };
    let err = RelayError::new("read proxy plaintext: sample failure", &stats);

    let event = proxy_tcp_failed_event(
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100)),
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443)),
        &selection,
        &sniff,
        "boringssl",
        &err,
        "async-proxy-tls",
    );

    assert_eq!(event["event"], "tcp_connection_failed");
    assert_eq!(event["tls_underlay"], "boringssl");
    assert!(event.get("execution").is_none());
    assert_eq!(event["executionDescriptor"]["schemaVersion"], 1);
    assert_eq!(event["executionDescriptor"]["executor"], "tcp-relay");
    assert_eq!(
        event["executionDescriptor"]["capability"],
        "stream-transport"
    );
    assert_eq!(event["executionDescriptor"]["network"], "tcp");
    assert_eq!(
        event["executionDescriptor"]["securityUnderlay"],
        "boringssl"
    );
    assert_eq!(event["executionDescriptor"]["protocolFraming"], "vless");
    assert_eq!(
        event["executionDescriptor"]["graphId"],
        "resident-graph:test-flow"
    );
    assert_eq!(event["error"], "read proxy plaintext: sample failure");
    assert_eq!(event["bytes_client_to_proxy"], 128);
    assert_eq!(event["bytes_proxy_to_client"], 64);
    assert_eq!(event["response_header_stripped"], true);
    assert_eq!(event["vision_unpadding_blocks"], 2);
    assert_eq!(event["vision_direct_command_seen"], false);
    assert_eq!(event["vision_raw_direct_recovered"], false);
    assert_eq!(event["vision_downlink_direct_active"], false);
    assert_eq!(event["proxy_group"], FLOW_OUTBOUND);
    assert_eq!(event["group_policy"], FLOW_POLICY);
    assert_eq!(event["node_tag"], FLOW_DIALER);
    assert_eq!(event["sniffed_domain"], FLOW_SNIFFED_DOMAIN);
}

#[test]
fn resident_tcp_selection_allows_builtin_direct_without_proxy_plan() {
    let router = tcp_router_for_test(fallback_matcher("user:2", 0), TcpDialMode::DomainPlusPlus);
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443));
    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "www.fixture.invalid",
            BpfRoutingResult {
                outbound: OUTBOUND_DIRECT,
                ..BpfRoutingResult::default()
            },
        )
        .unwrap();
    let TcpSelection::Direct(selection) = selection else {
        panic!("expected direct selection");
    };
    assert_eq!(selection.route.initial_outbound, OUTBOUND_DIRECT);
    assert_eq!(selection.route.final_outbound, OUTBOUND_DIRECT);
    assert_eq!(selection.route.final_mark, 0x1234);
    assert_eq!(selection.route.dial_target, dst.to_string());
    assert!(selection.route.dial_ip);
    assert!(!selection.route.userspace_route_executed);
    assert!(selection.mptcp);
}

#[test]
fn resident_tcp_selection_defaults_zero_mark_to_control_plane_mark() {
    let mut proxies = BTreeMap::new();
    proxies.insert(
        OutboundIndex::USER_DEFINED_MIN.value(),
        ResidentProxyGroupPlan::fixed_single_for_test(dummy_proxy_plan()),
    );
    let router = resident_tcp_router_for_test(
        proxies,
        fallback_matcher("direct", 0),
        TcpDialMode::Ip,
        Duration::from_millis(100),
        0,
        true,
    )
    .unwrap();
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443));
    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "",
            BpfRoutingResult {
                outbound: OUTBOUND_DIRECT,
                ..BpfRoutingResult::default()
            },
        )
        .unwrap();
    let TcpSelection::Direct(selection) = selection else {
        panic!("expected direct selection");
    };
    assert_eq!(
        selection.route.final_mark,
        super::super::plan::RESIDENT_CONTROL_PLANE_SO_MARK
    );
}

#[test]
fn resident_tcp_selection_reroutes_control_plane_result_to_direct() {
    let router = tcp_router_for_test(
        fallback_matcher("direct", 0x77),
        TcpDialMode::DomainPlusPlus,
    );
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 99), 443));
    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "www.reroute.test",
            BpfRoutingResult {
                outbound: OUTBOUND_CONTROL_PLANE_ROUTING,
                ..BpfRoutingResult::default()
            },
        )
        .unwrap();
    let TcpSelection::Direct(selection) = selection else {
        panic!("expected direct selection after userspace reroute");
    };
    assert_eq!(
        selection.route.initial_outbound,
        OUTBOUND_CONTROL_PLANE_ROUTING
    );
    assert_eq!(selection.route.final_outbound, OUTBOUND_DIRECT);
    assert_eq!(selection.route.final_mark, 0x77);
    assert_eq!(selection.route.dial_target, dst.to_string());
    assert!(selection.route.userspace_route_executed);
}

#[test]
fn resident_tcp_selection_returns_block_without_proxy_plan() {
    let router = tcp_router_for_test(fallback_matcher("user:2", 0), TcpDialMode::Ip);
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443));
    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "",
            BpfRoutingResult {
                outbound: OUTBOUND_BLOCK,
                ..BpfRoutingResult::default()
            },
        )
        .unwrap();
    let TcpSelection::Block(selection) = selection else {
        panic!("expected block selection");
    };
    assert_eq!(selection.route.final_outbound, OUTBOUND_BLOCK);
    assert_eq!(selection.route.final_mark, 0x1234);
}

#[test]
fn resident_tcp_selection_still_rejects_missing_user_proxy_plan() {
    let router = tcp_router_for_test(fallback_matcher("user:2", 0), TcpDialMode::Ip);
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443));
    let err = router
        .select_from_routing_result(
            peer,
            dst,
            "",
            BpfRoutingResult {
                outbound: 9,
                ..BpfRoutingResult::default()
            },
        )
        .unwrap_err();
    assert!(err.contains("no Rust proxy plan is available"));
    assert!(err.contains("unsupported protocol"));
}

#[test]
fn resident_tcp_selection_keeps_ip_target_when_domain_plus_plus_has_no_sniffed_domain() {
    let router = tcp_router_for_test(
        fallback_matcher("direct", 0x77),
        TcpDialMode::DomainPlusPlus,
    );
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(91, 108, 56, 177), 443));
    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "",
            BpfRoutingResult {
                outbound: OutboundIndex::USER_DEFINED_MIN.value(),
                mark: 0x55,
                ..BpfRoutingResult::default()
            },
        )
        .unwrap();
    let TcpSelection::Proxy(selection) = selection else {
        panic!("expected proxy selection");
    };
    assert_eq!(
        selection.route.initial_outbound,
        OutboundIndex::USER_DEFINED_MIN.value()
    );
    assert_eq!(
        selection.route.final_outbound,
        OutboundIndex::USER_DEFINED_MIN.value()
    );
    assert_eq!(selection.route.dial_target, dst.to_string());
    assert!(selection.route.dial_ip);
    assert!(!selection.route.userspace_route_executed);
    assert_eq!(selection.route.final_mark, 0x55);
}

#[test]
fn resident_tcp_selection_domain_mode_requires_real_domain() {
    let router = tcp_router_for_test(fallback_matcher("direct", 0x77), TcpDialMode::Domain);
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(91, 108, 56, 177), 443));
    let initial = BpfRoutingResult {
        outbound: OutboundIndex::USER_DEFINED_MIN.value(),
        mark: 0x55,
        ..BpfRoutingResult::default()
    };

    let selection = router
        .select_from_routing_result(peer, dst, "www.example.com", initial)
        .unwrap();
    let TcpSelection::Proxy(selection) = selection else {
        panic!("expected proxy selection");
    };
    assert_eq!(selection.route.dial_target, dst.to_string());
    assert!(selection.route.dial_ip);

    let selection = router
        .select_from_routing_result_with_domain_real(peer, dst, "www.example.com", initial, true)
        .unwrap();
    let TcpSelection::Proxy(selection) = selection else {
        panic!("expected proxy selection");
    };
    assert_eq!(selection.route.dial_target, "www.example.com:443");
    assert!(!selection.route.dial_ip);
    assert!(!selection.route.userspace_route_executed);
    assert_eq!(selection.route.final_mark, 0x55);
}

#[test]
fn resident_tcp_selection_uses_destination_ip_family_for_proxy_group() {
    let sections = dae_config::parser::parse_config(
        r#"
        global {
        lan_interface: daerust0
        }
        node {
        node_a: 'socks5://127.0.0.1:1080'
        node_b: 'socks5://127.0.0.2:1080'
        }
        group {
        proxy {
            filter: name(node_a, node_b)
            policy: min
        }
        }
        routing {
        fallback: proxy
        }
        "#,
    )
    .unwrap();
    let config = dae_config::schema::build_config(&sections).unwrap();
    let plan = super::super::plan::build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    group
        .record_check_result("node_a", NetworkType::TCP4, Some(20), 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP4, Some(200), 2)
        .unwrap();
    group
        .record_check_result("node_a", NetworkType::TCP6, Some(300), 3)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP6, Some(50), 4)
        .unwrap();
    let router = resident_tcp_router_for_test(
        plan.proxies.clone(),
        fallback_matcher("direct", 0),
        TcpDialMode::Ip,
        Duration::from_millis(100),
        0x1234,
        true,
    )
    .unwrap();
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let v4_dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443));
    let v6_dst = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 20),
        443,
        0,
        0,
    ));

    let v4_selection = router
        .select_from_routing_result(
            peer,
            v4_dst,
            "",
            BpfRoutingResult {
                outbound: OutboundIndex::USER_DEFINED_MIN.value(),
                ..BpfRoutingResult::default()
            },
        )
        .unwrap();
    let TcpSelection::Proxy(v4_selection) = v4_selection else {
        panic!("expected IPv4 proxy selection");
    };
    assert_eq!(v4_selection.proxy.node_tag, "node_a");

    let v6_selection = router
        .select_from_routing_result(
            peer,
            v6_dst,
            "",
            BpfRoutingResult {
                outbound: OutboundIndex::USER_DEFINED_MIN.value(),
                ..BpfRoutingResult::default()
            },
        )
        .unwrap();
    let TcpSelection::Proxy(v6_selection) = v6_selection else {
        panic!("expected IPv6 proxy selection");
    };
    assert_eq!(v6_selection.proxy.node_tag, "node_b");
}

#[test]
fn resident_tcp_router_and_runtime_summary_share_group_selector_state() {
    let sections = dae_config::parser::parse_config(
        r#"
        global {
        lan_interface: daerust0
        }
        node {
        node_a: 'socks5://127.0.0.1:1080'
        node_b: 'socks5://127.0.0.2:1080'
        }
        group {
        proxy {
            filter: name(node_a, node_b)
            policy: min
        }
        }
        routing {
        fallback: proxy
        }
        "#,
    )
    .unwrap();
    let config = dae_config::schema::build_config(&sections).unwrap();
    let plan = super::super::plan::build_resident_dataplane_plan(&config).unwrap();
    let default_outbound = plan.default_outbound.unwrap();
    let shared_groups = share_resident_proxy_groups(plan.proxies);
    let group = shared_groups.get(&default_outbound).unwrap();
    group
        .record_check_result("node_a", NetworkType::TCP4, Some(200), 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP4, Some(20), 2)
        .unwrap();
    let router = resident_tcp_router_for_test_shared(
        Arc::clone(&shared_groups),
        fallback_matcher("direct", 0),
        TcpDialMode::Ip,
        Duration::from_millis(100),
        0x1234,
        true,
    )
    .unwrap();
    let runtime_groups = shared_groups.values().cloned().collect::<Vec<_>>();
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 43100));
    let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 443));

    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "",
            BpfRoutingResult {
                outbound: default_outbound,
                ..BpfRoutingResult::default()
            },
        )
        .unwrap();
    let TcpSelection::Proxy(selection) = selection else {
        panic!("expected proxy selection");
    };
    assert_eq!(selection.proxy.node_tag, "node_b");
    let snapshot = super::super::resident_group_selector_snapshot_map(&runtime_groups);
    assert_eq!(snapshot["proxy"]["selectedNodeTag"], json!("node_b"));

    group
        .record_check_result("node_a", NetworkType::TCP4, Some(10), 3)
        .unwrap();
    let selection = router
        .select_from_routing_result(
            peer,
            dst,
            "",
            BpfRoutingResult {
                outbound: default_outbound,
                ..BpfRoutingResult::default()
            },
        )
        .unwrap();
    let TcpSelection::Proxy(selection) = selection else {
        panic!("expected proxy selection");
    };
    assert_eq!(selection.proxy.node_tag, "node_a");
    let snapshot = super::super::resident_group_selector_snapshot_map(&runtime_groups);
    assert_eq!(snapshot["proxy"]["selectedNodeTag"], json!("node_a"));
}

fn tcp_router_for_test(
    routing_matcher: RoutingMatcher,
    dial_mode: TcpDialMode,
) -> ResidentTcpRouter {
    let mut proxies = BTreeMap::new();
    proxies.insert(
        OutboundIndex::USER_DEFINED_MIN.value(),
        ResidentProxyGroupPlan::fixed_single_for_test(dummy_proxy_plan()),
    );
    resident_tcp_router_for_test(
        proxies,
        routing_matcher,
        dial_mode,
        Duration::from_millis(100),
        0x1234,
        true,
    )
    .unwrap()
}

#[test]
fn explicit_tcp_dns_route_selects_configured_outbound_without_a_sniffed_domain() {
    let router = tcp_router_for_test(fallback_matcher("direct", 0), TcpDialMode::Domain);
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 11), 43100));
    let original_dst = SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(198, 51, 100, 53),
        dae_dns::DNS_DEFAULT_PORT,
    ));
    let initial_route = BpfRoutingResult {
        outbound: OutboundIndex::USER_DEFINED_MIN.value(),
        must: 1,
        ..BpfRoutingResult::default()
    };

    assert!(!transparent_tcp_dns_fast_path_applies(
        original_dst,
        Some(&initial_route)
    ));
    let selection = router
        .select_from_routing_result(peer, original_dst, "", initial_route)
        .unwrap();
    let TcpSelection::Proxy(selection) = selection else {
        panic!("explicit TCP DNS route must retain its configured outbound");
    };
    assert_eq!(
        selection.route.initial_outbound,
        OutboundIndex::USER_DEFINED_MIN.value()
    );
    assert_eq!(
        selection.route.final_outbound,
        OutboundIndex::USER_DEFINED_MIN.value()
    );
    assert_eq!(selection.route.dial_target, original_dst.to_string());
}

fn fallback_matcher(outbound: &str, mark: u32) -> RoutingMatcher {
    RoutingMatcher::from_fixture_value(&json!({
        "matches": [
            {
                "type": "fallback",
                "outbound": outbound,
                "mark": mark
            }
        ],
        "domain_sets": [],
        "lpm_sets": []
    }))
    .unwrap()
}

fn dummy_proxy_plan() -> ResidentProxyPlan {
    ResidentProxyPlan {
        graph_id: "resident-graph:test-flow".to_owned(),
        graph_link_hash: "sha256:test-flow".to_owned(),
        redacted_link_source: "vless:<redacted>#flow".to_owned(),
        protocol: "vless",
        group_name: FLOW_OUTBOUND.to_owned(),
        group_policy: FLOW_POLICY.to_owned(),
        node_tag: FLOW_DIALER.to_owned(),
        server_host: "127.0.0.1".to_owned(),
        server_port: 443,
        server_name: "fixture.invalid".to_owned(),
        alpn: Vec::new(),
        flow: String::new(),
        net: "tcp".to_owned(),
        stream_host: String::new(),
        stream_path: String::new(),
        grpc_mode: GrpcMode::Gun,
        xhttp_download: None,
        xhttp_mode: ResidentXhttpMode::PacketUp,
        xhttp_settings: ResidentXhttpSettingsPlan::official_default(),
        xhttp_xmux: None,
        vless_mux: None,
        vless_hysteria: None,
        tls: "tls".to_owned(),
        allow_insecure: false,
        tcp_tls_trust: None,
        tls_fragment: None,
        utls_fingerprint: None,
        ech: None,
        reality: None,
        handler: ResidentProxyProtocolPlan::VlessVisionTcpTls {
            key: [0; 16],
            encryption: None,
        },
        execution: None,
        chain_parent: None,
        mark: 0,
        mptcp: false,
    }
}

#[test]
fn plain_http_connect_preserves_tunneled_bytes_read_with_response_head() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let listener = TokioTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nearly")
                .await
                .unwrap();
        });

        let mut client = TokioTcpStream::connect(address).await.unwrap();
        http_proxy_connect_plain_async(
            &mut client,
            "target.fixture.invalid:443",
            "",
            "",
            false,
            "",
            "",
        )
        .await
        .unwrap();
        let mut payload = [0_u8; 5];
        time::timeout(Duration::from_secs(1), client.read_exact(&mut payload))
            .await
            .expect("early tunneled bytes must remain readable")
            .unwrap();
        assert_eq!(&payload, b"early");
        server.await.unwrap();
    });
}

#[test]
fn tcp_flow_orchestration_future_remains_bounded() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _runtime_guard = runtime.enter();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (inbound, peer) = listener.accept().unwrap();
    inbound.set_nonblocking(true).unwrap();
    let inbound = TokioTcpStream::from_std(inbound).unwrap();
    let router = Arc::new(tcp_router_for_test(
        fallback_matcher("direct", 0),
        TcpDialMode::Ip,
    ));
    let event_lock = Arc::new(Mutex::new(()));
    let future = handle_tcp_connection_async_or_handoff(
        inbound,
        peer,
        router,
        ResidentStopSignal::shared(),
        Arc::new(ResidentDataplaneMetrics::default()),
        Path::new("tcp-flow-size-test.jsonl"),
        &event_lock,
    );

    let future_bytes = std::mem::size_of_val(&future);
    assert!(
        future_bytes <= 8 * 1024,
        "TCP flow orchestration future retained {future_bytes} bytes"
    );
    drop(future);
    drop(client);
}
