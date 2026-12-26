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
