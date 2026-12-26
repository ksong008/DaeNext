use super::*;

#[test]
fn resource_pool_policy_reports_bounded_defaults() {
    let policy = resource_pool_policy_json();

    assert_eq!(
        policy["udpEndpoint"]["defaultMaxEntries"],
        DEFAULT_UDP_ENDPOINT_POOL_MAX_ENTRIES
    );
    assert_eq!(
        policy["udpEndpoint"]["trimTarget"],
        udp_endpoint_pool_trim_target(DEFAULT_UDP_ENDPOINT_POOL_MAX_ENTRIES)
    );
    assert_eq!(policy["bufferPool"]["maxClassBytes"], 65536);
}
