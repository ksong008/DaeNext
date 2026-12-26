use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in super::super) struct UdpDnsPacketClass {
    pub(in super::super) is_dns: bool,
    pub(in super::super) nat_timeout: Duration,
}

pub(in super::super) fn classify_udp_packet_for_contract(
    original_dst_port: u16,
    payload: &[u8],
) -> UdpDnsPacketClass {
    if original_dst_port == DNS_DEFAULT_PORT && DnsPacketView::parse(payload).is_ok() {
        return UdpDnsPacketClass {
            is_dns: true,
            nat_timeout: Duration::from_millis(DNS_NAT_TIMEOUT_MS as u64),
        };
    }
    UdpDnsPacketClass {
        is_dns: false,
        nat_timeout: Duration::from_millis(DEFAULT_NAT_TIMEOUT_MS as u64),
    }
}
