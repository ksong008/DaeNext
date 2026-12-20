pub const ACTIVE_TCP_DEFAULT_TARGET_IP: &str = "198.18.50.1";
pub const ACTIVE_TCP_DEFAULT_CLIENT_IP: &str = "10.220.50.2";
pub const ACTIVE_TCP_DEFAULT_TARGET_PORT: u16 = 18080;
pub const ACTIVE_TCP_DEFAULT_SO_MARK: u32 = 1234;
pub const ACTIVE_TCP_DEFAULT_MPTCP: bool = true;

pub const ACTIVE_TCP_CLIENT_NETNS: &str = "dae50client";
pub const ACTIVE_TCP_LAN_HOST_IFACE: &str = "dae50lan0";
pub const ACTIVE_TCP_LAN_CLIENT_IFACE: &str = "dae50cli0";
pub const ACTIVE_TCP_LAN_GATEWAY_IP: &str = "10.220.50.1";
pub const ACTIVE_TCP_LAN_FILTER_PREF: &str = "49501";
pub const ACTIVE_TCP_LAN_SECTION: &str = "tc/lan_ingress_l2";

pub const ACTIVE_TCP_ROUTING_MAP_KERNEL_NAME: &str = "routing_map";
pub const ACTIVE_TCP_ROUTING_MAP_KEY_SIZE: u32 = 4;
pub const ACTIVE_TCP_ROUTING_MAP_VALUE_SIZE: u32 = 24;
pub const ACTIVE_TCP_ROUTING_MAP_KEY: u32 = 0;
pub const ACTIVE_TCP_MATCH_TYPE_FALLBACK: u8 = 10;
pub const ACTIVE_TCP_OUTBOUND_PROXY: u8 = 2;

pub const ACTIVE_UDP_DEFAULT_TARGET_IP: &str = "198.18.53.1";
pub const ACTIVE_UDP_DEFAULT_TARGET_PORT: u16 = 18083;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveTcpTopologyContract {
    pub client_netns: &'static str,
    pub lan_host_iface: &'static str,
    pub lan_client_iface: &'static str,
    pub lan_gateway_ip: &'static str,
    pub lan_filter_pref: &'static str,
    pub lan_section: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveTcpRoutingMapContract {
    pub map_name: &'static str,
    pub key_size: u32,
    pub value_size: u32,
    pub key: u32,
    pub match_type: u8,
    pub outbound: u8,
    pub mark: u32,
    pub must: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ActiveUdpEndpointContract {
    pub key_model: &'static str,
    pub nat_timeout_ms: i64,
    pub dns_nat_timeout_ms: i64,
    pub anyfrom_timeout_ms: i64,
    pub max_retry: i32,
    pub pool_max_entries_default: i32,
    pub dns_udp53_excluded: bool,
    pub live_endpoint_created: bool,
}

pub const fn active_tcp_topology_contract() -> ActiveTcpTopologyContract {
    ActiveTcpTopologyContract {
        client_netns: ACTIVE_TCP_CLIENT_NETNS,
        lan_host_iface: ACTIVE_TCP_LAN_HOST_IFACE,
        lan_client_iface: ACTIVE_TCP_LAN_CLIENT_IFACE,
        lan_gateway_ip: ACTIVE_TCP_LAN_GATEWAY_IP,
        lan_filter_pref: ACTIVE_TCP_LAN_FILTER_PREF,
        lan_section: ACTIVE_TCP_LAN_SECTION,
    }
}

pub const fn active_tcp_routing_map_contract(mark: u32) -> ActiveTcpRoutingMapContract {
    ActiveTcpRoutingMapContract {
        map_name: ACTIVE_TCP_ROUTING_MAP_KERNEL_NAME,
        key_size: ACTIVE_TCP_ROUTING_MAP_KEY_SIZE,
        value_size: ACTIVE_TCP_ROUTING_MAP_VALUE_SIZE,
        key: ACTIVE_TCP_ROUTING_MAP_KEY,
        match_type: ACTIVE_TCP_MATCH_TYPE_FALLBACK,
        outbound: ACTIVE_TCP_OUTBOUND_PROXY,
        mark,
        must: false,
    }
}

pub fn active_tcp_routing_fallback_value(contract: &ActiveTcpRoutingMapContract) -> [u8; 24] {
    let mut value = [0_u8; 24];
    value[17] = contract.match_type;
    value[18] = contract.outbound;
    value[20..24].copy_from_slice(&contract.mark.to_ne_bytes());
    value
}

pub const fn active_udp_endpoint_contract() -> ActiveUdpEndpointContract {
    ActiveUdpEndpointContract {
        key_model: "client-source-full-cone",
        nat_timeout_ms: super::udp_endpoint::DEFAULT_NAT_TIMEOUT_MS,
        dns_nat_timeout_ms: super::udp_endpoint::DNS_NAT_TIMEOUT_MS,
        anyfrom_timeout_ms: super::udp_endpoint::ANYFROM_TIMEOUT_MS,
        max_retry: super::udp_endpoint::MAX_RETRY,
        pool_max_entries_default: super::udp_endpoint::DEFAULT_UDP_ENDPOINT_POOL_MAX_ENTRIES,
        dns_udp53_excluded: true,
        live_endpoint_created: false,
    }
}

#[cfg(test)]
#[path = "../tests/unit/active/tests.rs"]
mod tests;
