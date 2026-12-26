use super::*;
#[tokio::test]
async fn transport_trace_constructs_details_only_inside_a_trace_scope() {
    let calls = std::cell::Cell::new(0);
    let input = || {
        calls.set(calls.get() + 1);
        ResidentDnsTransportTraceInput {
            upstream: "fixture".to_owned(),
            scheme: "udp",
            target: "127.0.0.1:53".parse().unwrap(),
            l4proto: L4Proto::Udp,
            route: DNS_TRANSPORT_ROUTE_DIRECT,
            started_at: Instant::now(),
            error: None,
        }
    };
    record_dns_transport_trace(input);
    assert_eq!(calls.get(), 0);
    let (_, attempts) = capture_dns_transport_trace_async(async {
        record_dns_transport_trace(input);
    })
    .await;
    assert_eq!(calls.get(), 1);
    assert_eq!(attempts.len(), 1);
}
