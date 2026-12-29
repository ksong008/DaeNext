use super::*;

#[test]
fn one_stream_error_does_not_evict_a_shared_connection_but_repeated_timeouts_do() {
    let mut count = 0;
    let timeout = ProxyDnsRequestError::deadline(ProxyDnsRequestStage::Read);
    let protocol = ProxyDnsRequestError::new(
        ProxyDnsRequestStage::Read,
        ProxyDnsRequestFailure::Protocol,
        "bad DNS answer",
    );
    assert!(!retire_exchange(&mut count, Some(&timeout), false));
    assert!(!retire_exchange(&mut count, Some(&protocol), false));
    assert_eq!(count, 0);
    assert!(!retire_exchange(&mut count, Some(&timeout), false));
    assert!(!retire_exchange(&mut count, None, false));
    assert_eq!(count, 0);
    for i in 1..=3 {
        assert_eq!(retire_exchange(&mut count, Some(&timeout), false), i == 3);
    }
    assert!(retire_exchange(&mut count, Some(&protocol), true));
}

#[test]
fn doq_requires_zero_response_id_before_restoring_client_id() {
    let query = build_dns_query_packet(927, "quic.example", 1).unwrap();
    assert!(restore_doq_id(&query, query.clone()).is_err());
    assert!(restore_doq_id(&query, vec![0]).is_err());
    let mut reply = query.clone();
    reply[..2].fill(0);
    assert_eq!(restore_doq_id(&query, reply).unwrap(), query);
}
