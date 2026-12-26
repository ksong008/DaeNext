use super::*;

#[test]
fn proxy_failure_class_controls_candidate_fallback_without_string_matching() {
    for failure in [
        ProxyDnsRequestFailure::Cancelled,
        ProxyDnsRequestFailure::Protocol,
        ProxyDnsRequestFailure::Capacity,
    ] {
        let error = ResidentDnsTransportError::proxy(ProxyDnsRequestError::new(
            ProxyDnsRequestStage::Read,
            failure,
            "fixture",
        ));
        assert!(!error.allows_next_candidate(), "failure={failure:?}");
    }

    let network = ResidentDnsTransportError::proxy(ProxyDnsRequestError::new(
        ProxyDnsRequestStage::Read,
        ProxyDnsRequestFailure::Network,
        "fixture",
    ));
    assert!(network.allows_next_candidate());
    let connect_deadline = ResidentDnsTransportError::proxy(ProxyDnsRequestError::new(
        ProxyDnsRequestStage::Connect,
        ProxyDnsRequestFailure::Deadline,
        "fixture",
    ));
    assert!(connect_deadline.allows_next_candidate());
    assert!(connect_deadline.invalidates_stale_target());
    let read_deadline = ResidentDnsTransportError::proxy(ProxyDnsRequestError::new(
        ProxyDnsRequestStage::Read,
        ProxyDnsRequestFailure::Deadline,
        "fixture",
    ));
    assert!(!read_deadline.allows_next_candidate());
    assert!(!read_deadline.invalidates_stale_target());
    let cleanup = ResidentDnsTransportError::proxy(ProxyDnsRequestError::new(
        ProxyDnsRequestStage::Cleanup,
        ProxyDnsRequestFailure::Network,
        "fixture",
    ));
    assert!(!cleanup.allows_next_candidate());
    assert!(ResidentDnsTransportError::message("direct failure").allows_next_candidate());
    let protocol = ResidentDnsTransportError::protocol("malformed DNS response");
    assert!(!protocol.allows_next_candidate());
    assert!(!protocol.invalidates_stale_target());
    let refresh = ResidentDnsTransportError::refresh("resolver unavailable");
    assert!(!refresh.allows_next_candidate());
    assert!(!refresh.invalidates_stale_target());
    assert!(!network.invalidates_stale_target());
    let connect_network = ResidentDnsTransportError::proxy(ProxyDnsRequestError::new(
        ProxyDnsRequestStage::Connect,
        ProxyDnsRequestFailure::Network,
        "fixture",
    ));
    assert!(connect_network.invalidates_stale_target());
    assert!(!ResidentDnsTransportError::message("connect timeout").invalidates_stale_target());
    let truncated = ResidentDnsTransportError::udp_truncated("127.0.0.1:53".parse().unwrap());
    assert!(truncated.allows_next_candidate());
    assert!(!truncated.invalidates_stale_target());
    assert!(truncated.is_udp_truncated());
    assert_eq!(truncated.to_string(), "127.0.0.1:53 UDP response truncated");

    let combined_connect = ResidentDnsTransportError::combined_attempts(
        "fixture retry",
        connect_deadline,
        connect_network,
    );
    assert!(combined_connect.invalidates_stale_target());
    let mixed = ResidentDnsTransportError::combined_attempts(
        "fixture retry",
        combined_connect,
        ResidentDnsTransportError::message("TLS certificate rejected"),
    );
    assert!(!mixed.invalidates_stale_target());
}
