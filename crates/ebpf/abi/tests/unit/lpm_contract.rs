use super::*;
use core::mem::{align_of, offset_of, size_of};

#[test]
fn lpm_key_layout_is_stable() {
    assert_eq!(size_of::<BpfLpmKey>(), 20);
    assert_eq!(align_of::<BpfLpmKey>(), 4);
    assert_eq!(offset_of!(BpfLpmKey, prefix_len), 0);
    assert_eq!(offset_of!(BpfLpmKey, data), 4);
}

#[test]
fn lpm_key_constructors_preserve_kernel_lookup_bytes() {
    let ipv4 = BpfLpmKey::from_ipv4_mapped(24, [192, 0, 2, 1]);
    assert_eq!(ipv4.prefix_len, 120);
    assert_eq!(
        ipv4.octets(),
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1]
    );

    let ipv6_address = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let ipv6 = BpfLpmKey::from_ipv6(64, ipv6_address);
    assert_eq!(ipv6.prefix_len, 64);
    assert_eq!(ipv6.octets(), ipv6_address);

    let mac = BpfLpmKey::from_mac([0x02, 0, 0, 0, 0, 1]);
    assert_eq!(mac.prefix_len, BPF_LPM_FULL_PREFIX_BITS);
    assert_eq!(
        mac.octets(),
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0, 0, 0, 0, 1]
    );
}

#[test]
fn routing_match_kinds_remain_wire_stable() {
    assert_eq!(
        [
            MATCH_TYPE_DOMAIN_SET,
            MATCH_TYPE_IP_SET,
            MATCH_TYPE_SOURCE_IP_SET,
            MATCH_TYPE_PORT,
            MATCH_TYPE_SOURCE_PORT,
            MATCH_TYPE_L4_PROTO,
            MATCH_TYPE_IP_VERSION,
            MATCH_TYPE_MAC,
            MATCH_TYPE_PROCESS_NAME,
            MATCH_TYPE_DSCP,
            MATCH_TYPE_FALLBACK,
        ],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    );
}
