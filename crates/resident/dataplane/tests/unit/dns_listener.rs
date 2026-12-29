#[cfg(feature = "dns-runtime-tests")]
#[path = "dns_listener/flight.rs"]
mod flight;

use super::tcp::handle_resident_dns_tcp_bind_connection_async;
use super::*;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use crate::ResidentGeodataStore;
use ::dns::{
    DNS_DEFAULT_PORT, DNS_FLAG_RESPONSE, DNS_HEADER_LEN, DNS_RCODE_MASK, DNS_RCODE_SERVFAIL,
    DnsPacketView,
};

pub(super) const QUERY: &[u8] = &[
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
    b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
];

fn dns_bind_test_addr() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DNS_DEFAULT_PORT)
}

fn dns_bind_endpoint(udp: bool, tcp: bool) -> ResidentDnsBindEndpoint {
    ResidentDnsBindEndpoint {
        udp,
        tcp,
        addr: dns_bind_test_addr(),
    }
}

fn dns_bind_value(scheme: Option<&str>) -> String {
    match scheme {
        Some(scheme) => format!("{scheme}://{}", dns_bind_test_addr()),
        None => dns_bind_test_addr().to_string(),
    }
}

#[test]
fn resident_dns_bind_endpoint_accepts_empty_udp_and_tcp_forms() {
    let udp = dns_bind_endpoint(true, false);
    let tcp = dns_bind_endpoint(false, true);
    let both = dns_bind_endpoint(true, true);

    assert_eq!(parse_resident_dns_bind_endpoint("").unwrap(), None);
    assert_eq!(
        parse_resident_dns_bind_endpoint(&dns_bind_value(None)).unwrap(),
        Some(udp)
    );
    assert_eq!(
        parse_resident_dns_bind_endpoint(&dns_bind_value(Some("udp"))).unwrap(),
        Some(udp)
    );
    assert_eq!(
        parse_resident_dns_bind_endpoint(&dns_bind_value(Some("tcp"))).unwrap(),
        Some(tcp)
    );
    assert_eq!(
        parse_resident_dns_bind_endpoint(&dns_bind_value(Some("tcp+udp"))).unwrap(),
        Some(both)
    );
    assert_eq!(
        parse_resident_dns_bind_endpoint(&dns_bind_value(Some("udp+tcp"))).unwrap(),
        Some(both)
    );
}

#[test]
fn resident_dns_bind_endpoint_rejects_invalid_values() {
    assert!(parse_resident_dns_bind_endpoint(&Ipv4Addr::LOCALHOST.to_string()).is_err());
    assert!(parse_resident_dns_bind_endpoint(&dns_bind_value(Some("http"))).is_err());
}

#[test]
fn dns_path_chosen_event_exposes_trace_summary_fields() {
    let local_addr = dns_bind_test_addr();
    let peer = SocketAddr::new(
        local_addr.ip(),
        local_addr
            .port()
            .saturating_add(u16::from(QUERY[0] != QUERY[1])),
    );
    let handler = "resident-dns-udp";
    let network = handler.strip_prefix("resident-dns-").unwrap();
    let request = DnsPacketView::parse(QUERY).unwrap();
    let question = request.questions().next().unwrap();
    let qname = question.qname_to_canonical_string().unwrap();
    let qtype = question.qtype();
    let qclass = question.qclass();
    let upstream_tag = qname.trim_end_matches('.').to_owned();
    let upstream = Some(upstream_tag.clone());
    let upstream_scheme = Some(network);
    let upstream_chain = vec![upstream_tag.clone()];
    let reroutes = 0_usize;
    let fallback = false;
    let rcode = Some(u16::from(QUERY[3] & DNS_RCODE_MASK as u8));
    let request_bytes = QUERY.len();
    let response_bytes = request_bytes.saturating_add(DNS_HEADER_LEN);
    let sent_bytes = Some(response_bytes);
    let transport_target = local_addr.to_string();
    let trace_plan = ResidentDnsPlan::asis(0);
    let mut trace = ResidentDnsTraceSummary::from_request(&trace_plan, &request).unwrap();
    trace.upstream = upstream.clone();
    trace.upstream_scheme = upstream_scheme;
    trace.upstream_chain = upstream_chain.clone();
    trace.reroutes = reroutes;
    trace.fallback = fallback;
    trace.rcode = rcode;
    let reason = format!("{}:{}", trace.request_routing, trace.response_routing);
    trace.reason = reason.clone();
    trace.cache_ms = u64::try_from(request.question_count()).unwrap_or_default();
    trace.routing_ms = u64::try_from(request_bytes).unwrap_or_default();
    trace.upstream_ms = u64::try_from(response_bytes).unwrap_or_default();
    trace.total_ms = trace
        .cache_ms
        .saturating_add(trace.routing_ms)
        .saturating_add(trace.upstream_ms);
    trace.transport_attempts = vec![ResidentDnsTransportTrace {
        upstream: upstream_tag,
        scheme: network,
        target: transport_target.clone(),
        target_family: if local_addr.is_ipv6() {
            DNS_TRANSPORT_TARGET_FAMILY_IPV6
        } else {
            DNS_TRANSPORT_TARGET_FAMILY_IPV4
        },
        l4proto: network,
        route: DNS_TRANSPORT_ROUTE_DIRECT,
        elapsed_ms: trace.upstream_ms,
        outcome: DNS_TRANSPORT_OUTCOME_SUCCESS,
        error: None,
    }];
    let event = dns_path_chosen_event(DnsPathChosenEventInput {
        local_addr,
        peer,
        network,
        handler,
        request_bytes,
        response_bytes,
        sent_bytes,
        send_error: None,
        trace: &trace,
    });

    assert_eq!(event["event"], "dns_path_chosen");
    assert_eq!(event["network"], network);
    assert_eq!(event["handler"], handler);
    assert_eq!(event["qname"], qname);
    assert_eq!(event["qtype"], qtype);
    assert_eq!(event["qclass"], qclass);
    assert_eq!(event["cache"], trace.cache);
    assert_eq!(event["routing"], trace.request_routing);
    assert!(event.get("request_routing").is_none());
    assert_eq!(event["response_routing"], trace.response_routing);
    assert_eq!(event["upstream"], json!(upstream));
    assert_eq!(event["upstream_scheme"], json!(upstream_scheme));
    assert_eq!(event["upstream_chain"][0], upstream_chain[0]);
    assert_eq!(event["reroutes"], reroutes);
    assert_eq!(event["fallback"], fallback);
    assert_eq!(event["rcode"], json!(rcode));
    assert_eq!(event["sent_bytes"], json!(sent_bytes));
    assert_eq!(event["reason"], reason);
    assert_eq!(event["total_ms"], trace.total_ms);
    assert_eq!(event["cache_ms"], trace.cache_ms);
    assert_eq!(event["routing_ms"], trace.routing_ms);
    assert_eq!(event["upstream_ms"], trace.upstream_ms);
    assert_eq!(
        event["transport_attempts"][0]["route"],
        DNS_TRANSPORT_ROUTE_DIRECT
    );
    assert_eq!(event["transport_attempts"][0]["target"], transport_target);
    assert_eq!(
        event["transport_attempts"][0]["target_family"],
        if local_addr.is_ipv6() {
            DNS_TRANSPORT_TARGET_FAMILY_IPV6
        } else {
            DNS_TRANSPORT_TARGET_FAMILY_IPV4
        }
    );
}

#[test]
fn dns_bind_failure_response_returns_servfail_for_valid_query() {
    let response = dns_bind_failure_response(QUERY).unwrap();
    let flags = u16::from_be_bytes([response[2], response[3]]);

    assert_eq!(&response[0..2], &QUERY[0..2]);
    assert_eq!(flags & DNS_RCODE_MASK, DNS_RCODE_SERVFAIL);
    assert_eq!(&response[DNS_HEADER_LEN..], &QUERY[DNS_HEADER_LEN..]);
}

#[test]
fn dns_bind_failure_response_ignores_non_request_payload() {
    let mut response = QUERY.to_vec();
    response[2] |= (DNS_FLAG_RESPONSE >> 8) as u8;

    assert!(dns_bind_failure_response(&response).is_none());
    assert!(dns_bind_failure_response(&[]).is_none());
}

#[tokio::test]
async fn dns_bind_tcp_pipeline_does_not_serialize_a_later_query() {
    let upstream_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    let upstream_server = tokio::spawn(async move {
        let (mut stream, _) = upstream_listener.accept().await.unwrap();
        let mut frame_reader = DnsTcpFrameReader::default();
        let first = frame_reader.read_frame(&mut stream).await.unwrap().unwrap();
        let second = frame_reader.read_frame(&mut stream).await.unwrap().unwrap();
        let fast = if dns_packet_id_for_test(&first) == 0x2222 {
            first
        } else {
            second
        };
        let response = dns_a_response_for_test(&fast, [192, 0, 2, 80]);
        write_dns_tcp_payload_async(&mut stream, &response)
            .await
            .unwrap();
        time::sleep(Duration::from_secs(2)).await;
    });
    let input = format!(
        r#"
            global {{}}
            routing {{}}
            dns {{
              upstream {{ primary: 'tcp://{upstream_addr}' }}
              routing {{ request {{ fallback: primary }} }}
            }}
            "#
    );
    let sections = ::config::parser::parse_config(&input).unwrap();
    let config = ::config::schema::build_config(&sections).unwrap();
    let geodata = ResidentGeodataStore::new(Vec::<PathBuf>::new());
    let dns = Arc::new(
        build_resident_dns_plan_with_refresh_interval(&config, &geodata, Duration::from_secs(60))
            .unwrap(),
    );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let local_addr = listener.local_addr().unwrap();
    let mut client = TokioTcpStream::connect(local_addr).await.unwrap();
    let (server_stream, peer) = listener.accept().await.unwrap();
    let stop = ResidentStopSignal::shared();
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let permit = Arc::new(Semaphore::new(1)).acquire_owned().await.unwrap();
    let event_file = std::env::temp_dir().join(format!(
        "daed-dns-bind-pipeline-{}.jsonl",
        std::process::id()
    ));
    let handler_stop = Arc::clone(&stop);
    let handler = tokio::spawn(handle_resident_dns_tcp_bind_connection_async(
        server_stream,
        peer,
        local_addr,
        dns,
        metrics,
        handler_stop,
        Arc::new(Semaphore::new(16)),
        event_file.clone(),
        Arc::new(Mutex::new(())),
        ResidentDnsResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory),
        permit,
    ));
    let slow = dns_query_for_test(0x1111, "slow.example");
    let fast = dns_query_for_test(0x2222, "fast.example");
    write_dns_tcp_payload_async(&mut client, &slow)
        .await
        .unwrap();
    write_dns_tcp_payload_async(&mut client, &fast)
        .await
        .unwrap();
    let response = time::timeout(
        Duration::from_secs(1),
        read_dns_tcp_payload_async(&mut client),
    )
    .await
    .expect("later DNS query was serialized behind a blackholed query")
    .unwrap()
    .unwrap();
    assert_eq!(dns_packet_id_for_test(&response), 0x2222);
    stop.store(true, Ordering::Relaxed);
    time::timeout(Duration::from_secs(1), handler)
        .await
        .unwrap()
        .unwrap();
    upstream_server.abort();
    let _ = std::fs::remove_file(event_file);
}

fn dns_packet_id_for_test(packet: &[u8]) -> u16 {
    u16::from_be_bytes([packet[0], packet[1]])
}

pub(super) fn dns_query_for_test(id: u16, domain: &str) -> Vec<u8> {
    let mut query = Vec::new();
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&0x0100_u16.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    query.extend_from_slice(&[0_u8; 6]);
    for label in domain.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&1_u16.to_be_bytes());
    query.extend_from_slice(&1_u16.to_be_bytes());
    query
}

fn dns_a_response_for_test(query: &[u8], address: [u8; 4]) -> Vec<u8> {
    let view = DnsPacketView::parse(query).unwrap();
    let mut response = Vec::new();
    response.extend_from_slice(&query[0..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..view.answer_offset()]);
    response.extend_from_slice(&0xc00c_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&60_u32.to_be_bytes());
    response.extend_from_slice(&4_u16.to_be_bytes());
    response.extend_from_slice(&address);
    response
}

#[tokio::test]
async fn udp_protocol_reply_budget_is_bounded_and_refills_per_listener() {
    let a = BindUdpSocket::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap());
    let b = BindUdpSocket::new(TokioUdpSocket::bind("127.0.0.1:0").await.unwrap());
    let start = time::Instant::now();
    for _ in 0..64 {
        assert!(a.allow_error(start));
    }
    assert!(!a.allow_error(start));
    assert!(b.allow_error(start));
    assert!(a.allow_error(start + std::time::Duration::from_millis(4)));
    assert!(!a.allow_error(start + std::time::Duration::from_millis(4)));
}

#[tokio::test]
async fn log_contract_tcp_udp_choose_one_dns_result_per_success() {
    use ::lifecycle::events::{
        ResidentEventLogDecision, set_event_log_policies, set_event_log_sink,
    };
    let out = Arc::new(Mutex::new(Vec::new()));
    let captured = Arc::clone(&out);
    set_event_log_sink(Some(Arc::new(move |e| {
        if e["peer"] == dns_bind_test_addr().to_string() {
            captured.lock().unwrap().push(e.clone());
        }
    })));
    let view = DnsPacketView::parse(QUERY).unwrap();
    let plan = ResidentDnsPlan::asis(0);
    let path = ResidentDnsTraceSummary::from_request(&plan, &view).unwrap();
    for network in ["tcp", "udp"] {
        for (trace, debug) in [(false, false), (false, true), (true, true)] {
            set_event_log_policies(
                None,
                Some(Arc::new(move |m| ResidentEventLogDecision {
                    persist: if m.name() == "dns_path_chosen" {
                        trace
                    } else {
                        debug
                    },
                    ..Default::default()
                })),
            );
            let diag = DnsDiagnostic::begin();
            assert_eq!(diag.trace, trace);
            diag.complete(
                std::path::Path::new("unused"),
                &Mutex::new(()),
                dns_bind_test_addr(),
                dns_bind_test_addr(),
                network,
                QUERY,
                QUERY,
                QUERY.len(),
                trace.then_some(&path),
            );
            let rows = std::mem::take(&mut *out.lock().unwrap());
            assert_eq!(rows.len(), usize::from(debug));
            if debug {
                assert_eq!(
                    rows[0]["event"],
                    if trace {
                        "dns_path_chosen"
                    } else {
                        "dns_bind_query_finished"
                    }
                );
                assert_eq!(rows[0].get("transport_attempts").is_some(), trace);
                assert!(rows[0]["qname"].is_string());
                assert!(rows[0]["elapsed_ms"].is_number());
            }
        }
    }
    // Drive the transparent adapters against a local, unprivileged upstream.
    let socket = TokioUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = socket.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, client) = socket.recv_from(&mut buf).await.unwrap();
            let wire = dns_a_response_for_test(&buf[..n], [192, 0, 2, 7]);
            socket.send_to(&wire, client).await.unwrap();
        }
    });
    let cfg = format!(
        "global {{}}
routing {{}}
dns {{
upstream {{ primary: 'udp://{addr}' }}
routing {{ request {{ fallback: primary }} }}
}}"
    );
    let sections = ::config::parser::parse_config(&cfg).unwrap();
    let config = ::config::schema::build_config(&sections).unwrap();
    let geo = ResidentGeodataStore::new(Vec::<PathBuf>::new());
    let plan = Arc::new(
        build_resident_dns_plan_with_refresh_interval(&config, &geo, Duration::from_secs(60))
            .unwrap(),
    );
    let log = TransparentDnsLog::new(PathBuf::from("unused"), Arc::default());
    let tcp = crate::tcp::ResidentTcpDnsResolverPort::with_log(
        ::resolver::ResidentDnsResolver::new(plan.clone()),
        log.clone(),
    );
    let udp = ::resolver::ResidentDnsDispatcher::new(plan);
    for network in ["tcp", "udp"] {
        for level in ["info", "debug", "trace"] {
            set_event_log_policies(
                None,
                Some(Arc::new(move |m| ResidentEventLogDecision {
                    persist: level == "trace"
                        || (level == "debug" && m.name() == "dns_bind_query_finished"),
                    ..Default::default()
                })),
            );
            let domain = format!("{network}-{level}.example");
            let request = dns_query_for_test(1234, &domain);
            let response = time::timeout(Duration::from_secs(3), async {
                if network == "tcp" {
                    tcp.query_tcp_from(dns_bind_test_addr(), addr, &request)
                        .await
                } else {
                    log.query(
                        TransparentResolver::Udp(&udp),
                        dns_bind_test_addr(),
                        addr,
                        &request,
                    )
                    .await
                }
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(dns_packet_id_for_test(&response), 1234);
            assert_eq!(response[3] & 15, 0);
            let rows = std::mem::take(&mut *out.lock().unwrap());
            assert_eq!(rows.len(), usize::from(level != "info"));
            if let Some(row) = rows.first() {
                assert_eq!(row["network"], network);
                assert_eq!(row["service"], "transparent-dns");
                assert_eq!(
                    row["event"],
                    if level == "trace" {
                        "dns_path_chosen"
                    } else {
                        "dns_bind_query_finished"
                    }
                );
                assert_eq!(row["qname"].as_str().unwrap().trim_end_matches('.'), domain);
                assert!(row.get("sent_bytes").is_none());
                assert_eq!(row.get("transport_attempts").is_some(), level == "trace");
            }
        }
    }
    server.abort();
    set_event_log_policies(None, None);
    set_event_log_sink(None);
}
