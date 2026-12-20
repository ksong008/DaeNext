use std::net::SocketAddr;

use dae_datapath::OUTBOUND_CONTROL_PLANE_ROUTING;
use dae_dns::{DNS_DEFAULT_PORT, DnsPacketView};
use dae_ebpf_support::BpfRoutingResult;

pub(super) fn resident_udp_dns_fast_path_applies(original_dst: SocketAddr) -> bool {
    original_dst.port() == DNS_DEFAULT_PORT
}

pub(super) fn resident_udp_dns_fast_path_can_bypass_missing_tuple(
    original_dst: SocketAddr,
    payload: &[u8],
) -> bool {
    resident_udp_dns_fast_path_applies(original_dst) && resident_udp_payload_is_dns_request(payload)
}

pub(super) fn minimal_resident_dns_routing_result() -> BpfRoutingResult {
    BpfRoutingResult {
        outbound: OUTBOUND_CONTROL_PLANE_ROUTING,
        ..BpfRoutingResult::default()
    }
}

fn resident_udp_payload_is_dns_request(payload: &[u8]) -> bool {
    let Ok(request) = DnsPacketView::parse(payload) else {
        return false;
    };
    !request.response() && request.question_count() > 0
}

#[cfg(test)]
#[path = "../../../tests/unit/udp/manager/dns_fast_path/tests.rs"]
mod tests;
