use super::*;
use core::mem::{align_of, offset_of, size_of};

#[test]
fn shared_abi_layout_is_stable() {
    assert_eq!(size_of::<BpfDaeParam>(), 48);
    assert_eq!(align_of::<BpfDaeParam>(), 8);
    assert_eq!(offset_of!(BpfDaeParam, tproxy_port_protect), 23);
    assert_eq!(offset_of!(BpfDaeParam, abi_version), 32);
    assert_eq!(size_of::<BpfMatchSet>(), 24);
    assert_eq!(size_of::<BpfRedirectEntry>(), 24);
    assert_eq!(size_of::<BpfTcpRedirect>(), 32);
    assert_eq!(offset_of!(BpfTcpRedirect, entry), 0);
    assert_eq!(size_of::<BpfTcpOwner>(), 36);
    assert_eq!(offset_of!(BpfTcpOwner, lock), 32);
    assert_eq!(size_of::<BpfRedirectKey>(), 48);
    assert_eq!(size_of::<BpfRoutingResult>(), 36);
    assert_eq!(size_of::<BpfTuplesKey>(), 40);
    assert_eq!(
        core::any::type_name::<BpfTimerOpaque>(),
        "dae_ebpf_abi::bpf_timer"
    );
    assert_eq!(size_of::<BpfTimerOpaque>(), 16);
    assert_eq!(align_of::<BpfTimerOpaque>(), 8);
    assert_eq!(size_of::<BpfUdpRedirect>(), 56);
    assert_eq!(offset_of!(BpfUdpRedirect, entry), 0);
    assert_eq!(offset_of!(BpfUdpRedirect, timer), 40);
    assert_eq!(size_of::<BpfUdpConnState>(), 40);
    assert_eq!(offset_of!(BpfUdpConnState, timer), 16);
    assert_eq!(offset_of!(BpfUdpConnState, cached_route), 32);
    assert_eq!(offset_of!(BpfUdpConnState, reply_wakeup), 1);
    assert_eq!(offset_of!(BpfUdpConnState, domain_rule), 2);
    assert_eq!(offset_of!(BpfUdpConnState, lock), 4);
    assert_eq!(offset_of!(BpfUdpConnState, last_seen_ns), 8);
    assert_eq!(offset_of!(BpfUdpConnState, is_wan_ingress_direction), 0);
    assert_eq!(size_of::<BpfTproxyMetrics>(), 120);
    assert_eq!(align_of::<BpfTproxyMetrics>(), 8);
    assert_eq!(
        core::mem::offset_of!(BpfTproxyMetrics, redirect_track_update_failure_total),
        24
    );
    assert_eq!(
        core::mem::offset_of!(BpfTproxyMetrics, redirect_peer_lookup_miss_total),
        32
    );
    assert_eq!(
        core::mem::offset_of!(BpfTproxyMetrics, redirect_peer_abi_mismatch_total),
        40
    );
    assert_eq!(
        core::mem::offset_of!(BpfTproxyMetrics, redirect_return_lookup_miss_total),
        48
    );
    assert_eq!(
        core::mem::offset_of!(BpfTproxyMetrics, redirect_return_abi_mismatch_total),
        56
    );
}
