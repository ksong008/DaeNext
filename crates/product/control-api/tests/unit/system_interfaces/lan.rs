use super::*;

fn nic(name: &str, default_route: bool) -> LanCandidate {
    LanCandidate {
        name: name.to_owned(),
        up: true,
        addressed: true,
        default_route,
        eligible: true,
    }
}

#[test]
fn router_selects_lan_instead_of_default_route_wan() {
    let items = [nic("wan", true), nic("br-lan", false)];
    assert_eq!(
        recommended_lan_names(&items, None),
        HashSet::from(["br-lan".to_owned()])
    );
}

#[test]
fn single_interface_side_router_retains_its_uplink() {
    assert_eq!(
        recommended_lan_names(&[nic("eth0", true)], None),
        HashSet::from(["eth0".to_owned()])
    );
}

#[test]
fn down_or_unaddressed_lan_does_not_fall_back_to_wan() {
    for (up, addressed) in [(false, true), (true, false)] {
        let mut lan = nic("eth1", false);
        lan.up = up;
        lan.addressed = addressed;
        assert!(recommended_lan_names(&[nic("eth0", true), lan], None).is_empty());
    }
}

#[test]
fn multiple_wan_devices_are_not_lan_candidates() {
    assert!(recommended_lan_names(&[nic("eth0", true), nic("eth1", true)], None).is_empty());
}

#[test]
fn missing_route_information_does_not_label_all_nics_as_lan() {
    assert!(recommended_lan_names(&[nic("eth0", false), nic("eth1", false)], None).is_empty());
}

#[test]
fn sysfs_excludes_bridge_members_tunnels_and_container_bridges() {
    let root = std::env::temp_dir().join(format!(
        "daed-lan-topology-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    for path in [
        "eth0/device",
        "eth0/master",
        "br-lan/bridge",
        "eth1/device",
        "docker0/bridge",
        "br-012345abcdef/bridge",
        "tap0/bridge",
        "veth123",
        "wg0",
    ] {
        fs::create_dir_all(root.join(path)).unwrap();
    }
    fs::write(root.join("tap0/tun_flags"), "1").unwrap();
    for name in [
        "eth0",
        "docker0",
        "br-012345abcdef",
        "tap0",
        "veth123",
        "wg0",
        "lo",
        "dae0",
    ] {
        assert!(!is_lan_device(&root, name), "{name}");
    }
    for name in ["br-lan", "eth1"] {
        assert!(is_lan_device(&root, name), "{name}");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn openwrt_explicit_lan_wins_even_when_it_has_the_default_route() {
    let items = [
        nic("br-lan", true),
        nic("br-guest", false),
        nic("wan", true),
    ];
    assert_eq!(
        recommended_lan_names(&items, Some(&["br-lan".to_owned()])),
        HashSet::from(["br-lan".to_owned()])
    );
    assert!(recommended_lan_names(&items, Some(&["unavailable".to_owned()])).is_empty());
    assert!(recommended_lan_names(&items, Some(&[])).is_empty());
}

#[test]
fn virtual_interfaces_do_not_disrupt_single_nic_detection() {
    let mut virtual_nic = nic("docker0", false);
    virtual_nic.eligible = false;
    assert_eq!(
        recommended_lan_names(&[nic("eth0", true), virtual_nic], None),
        HashSet::from(["eth0".to_owned()])
    );
}

#[test]
fn link_local_and_loopback_addresses_are_not_lan_evidence() {
    for address in [
        "127.0.0.1/8",
        "169.254.1.2/16",
        "::1/128",
        "fe80::1/64",
        "0.0.0.0",
        "224.0.0.1",
        "bad",
    ] {
        assert!(!is_usable_address(address), "{address}");
    }
    for address in [
        "192.168.1.1/24",
        "10.0.0.1/24",
        "2001:db8::1/64",
        "fd00::1/64",
    ] {
        assert!(is_usable_address(address), "{address}");
    }
}
