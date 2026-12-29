use super::*;
use crate::plan::resident_tcp_check_network_type;
use ::protocols::{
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

#[tokio::test]
async fn explicit_tcp_dns_route_selects_configured_outbound_without_a_sniffed_domain() {
    let router = tcp_router_for_test(fallback_matcher("direct", 0), TcpDialMode::Domain);
    let peer = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 11), 43100));
    let original_dst = SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(198, 51, 100, 53),
        ::dns::DNS_DEFAULT_PORT,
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
        .await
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
        node_dns: None,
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

#[path = "tcp/protocols.rs"]
mod protocols;
#[path = "tcp/selection.rs"]
mod selection;
#[path = "tcp/streams.rs"]
mod streams;
#[path = "tcp/websocket.rs"]
mod websocket;
