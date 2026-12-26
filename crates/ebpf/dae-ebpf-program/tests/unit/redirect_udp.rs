use super::*;

#[test]
fn only_identical_recent_forward_metadata_can_skip_the_lock() {
    let mut value = BpfUdpRedirect {
        last_seen_ns: 100,
        ..Default::default()
    };
    let entry = value.entry;
    unsafe {
        assert!(already_published(&value, &entry, 100));
        assert!(already_published(&value, &entry, 1_000_000_099));
        assert!(!already_published(&value, &entry, 1_000_000_100));
        assert!(!already_published(&value, &entry, 99));
        for different in [
            BpfRedirectEntry {
                ifindex: 3,
                ..entry
            },
            BpfRedirectEntry {
                smac: [1; 6],
                ..entry
            },
            BpfRedirectEntry {
                dmac: [2; 6],
                ..entry
            },
            BpfRedirectEntry {
                from_wan: 1,
                ..entry
            },
            BpfRedirectEntry {
                link_layer: 1,
                ..entry
            },
            BpfRedirectEntry {
                abi_version: 1,
                ..entry
            },
            BpfRedirectEntry {
                vlan_metadata: 2,
                ..entry
            },
            BpfRedirectEntry {
                vlan_tci: [0, 123],
                ..entry
            },
        ] {
            assert!(!already_published(&value, &different, 101));
        }
        for stamp in [udp_timer::PENDING, udp_timer::RETIRING] {
            value.last_seen_ns = stamp;
            assert!(!already_published(&value, &entry, 101));
        }
    }
}

#[test]
fn delayed_inserter_preserves_newer_activity_and_cannot_revive_a_reply() {
    let key = BpfRedirectKey::zeroed();
    let mut reply = BpfUdpRedirect::default();
    unsafe {
        // The observer finished setup while the NOEXIST winner was delayed.
        assert!(access(&key, &mut reply, false, 200, || {}));
        assert!(access(&key, &mut reply, true, 100, || {}));
        assert_eq!(reply.last_seen_ns, 200);
        reply.last_seen_ns = udp_timer::RETIRING;
        assert!(!access(&key, &mut reply, true, 300, || panic!()));
    }
}
