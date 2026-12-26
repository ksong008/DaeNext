use super::{
    ACTIVE_TCP_DEFAULT_MPTCP, ACTIVE_TCP_DEFAULT_SO_MARK, ACTIVE_TCP_MATCH_TYPE_FALLBACK,
    ACTIVE_TCP_OUTBOUND_PROXY, ACTIVE_UDP_DEFAULT_TARGET_PORT, active_tcp_routing_fallback_value,
    active_tcp_routing_map_contract, active_tcp_topology_contract, active_udp_endpoint_contract,
};
use crate::{DEFAULT_UDP_ENDPOINT_POOL_MAX_ENTRIES, DNS_NAT_TIMEOUT_MS};

#[test]
fn active_tcp_contract_preserves_topology_and_routing_map_layout() {
    let topology = active_tcp_topology_contract();
    assert_eq!(topology.client_netns, "dae50client");
    assert_eq!(topology.lan_host_iface, "dae50lan0");
    assert_eq!(topology.lan_client_iface, "dae50cli0");
    assert_eq!(topology.lan_gateway_ip, "10.220.50.1");

    let routing = active_tcp_routing_map_contract(ACTIVE_TCP_DEFAULT_SO_MARK);
    assert_eq!(routing.map_name, "routing_map");
    assert_eq!(routing.key_size, 4);
    assert_eq!(routing.value_size, 24);
    assert_eq!(routing.match_type, ACTIVE_TCP_MATCH_TYPE_FALLBACK);
    assert_eq!(routing.outbound, ACTIVE_TCP_OUTBOUND_PROXY);
    assert!(!routing.must);
    const { assert!(ACTIVE_TCP_DEFAULT_MPTCP) };

    let value = active_tcp_routing_fallback_value(&routing);
    assert_eq!(value[17], ACTIVE_TCP_MATCH_TYPE_FALLBACK);
    assert_eq!(value[18], ACTIVE_TCP_OUTBOUND_PROXY);
    assert_eq!(&value[20..24], &ACTIVE_TCP_DEFAULT_SO_MARK.to_ne_bytes());
}

#[test]
fn active_udp_contract_preserves_endpoint_pool_rules() {
    let contract = active_udp_endpoint_contract();
    assert_eq!(ACTIVE_UDP_DEFAULT_TARGET_PORT, 18083);
    assert_eq!(contract.key_model, "client-source-full-cone");
    assert_eq!(contract.dns_nat_timeout_ms, DNS_NAT_TIMEOUT_MS);
    assert_eq!(
        contract.pool_max_entries_default,
        DEFAULT_UDP_ENDPOINT_POOL_MAX_ENTRIES
    );
    assert!(contract.dns_udp53_excluded);
    assert!(!contract.live_endpoint_created);
}
