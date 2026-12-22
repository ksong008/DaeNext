//! Real timer expiry and UDP direction ownership at the physical LAN boundary.
use super::listener_lifecycle_tests::{
    bytes, load, loaded_with_dae0_ifindex, loaded_with_timeout, map_fd, packet, tuple,
};
use super::*;
use crate::runtime_maps::{lookup_map_elem_bytes, update_map_elem_bytes};
use crate::{BpfMatchSet, BpfTuplesKey, BpfUdpConnState};
use aya::programs::{TestRun, TestRunOptions};
use std::os::fd::AsFd;

fn run(loaded: &AyaUserspaceLoadedObject, name: &str, data: &[u8], ingress: u32) -> u32 {
    // Linux __sk_buff prefix, through tc_index. Only ifindex/ingress_ifindex
    // are set; the kernel supplies actual packet length and protocol.
    let mut context = [0u32; 12];
    context[9] = ingress;
    context[10] = 1; // loopback exists in the isolated test namespace
    let program: &SchedClassifier = loaded.ebpf.program(name).unwrap().try_into().unwrap();
    program
        .test_run(TestRunOptions {
            data_in: Some(data),
            ctx_in: Some(bytes(&context)),
            ..Default::default()
        })
        .unwrap()
        .return_value
}

pub(super) fn flow(ipv6: bool) -> (Vec<u8>, Vec<u8>, BpfTuplesKey) {
    let (data, key, offset) = if ipv6 {
        let mut data = vec![0; 14 + 40 + 20];
        data[12..14].copy_from_slice(&[0x86, 0xdd]);
        data[14] = 0x60;
        data[18..20].copy_from_slice(&20u16.to_be_bytes());
        data[20] = 17;
        data[21] = 64;
        let mut key = tuple(17);
        key.sip.u6_addr8 = [0; 16];
        key.sip.u6_addr8[0] = 0xfd;
        key.sip.u6_addr8[15] = 1;
        key.dip = key.sip;
        key.dip.u6_addr8[15] = 2;
        data[22..38].copy_from_slice(&key.sip.u6_addr8);
        data[38..54].copy_from_slice(&key.dip.u6_addr8);
        data[54..56].copy_from_slice(&1234u16.to_be_bytes());
        data[56..58].copy_from_slice(&443u16.to_be_bytes());
        data[58..60].copy_from_slice(&20u16.to_be_bytes());
        (data, key, 54)
    } else {
        (packet(17), tuple(17), 34)
    };
    let mut reverse = data.clone();
    if ipv6 {
        reverse[22..38].copy_from_slice(&data[38..54]);
        reverse[38..54].copy_from_slice(&data[22..38]);
    } else {
        reverse[26..30].copy_from_slice(&data[30..34]);
        reverse[30..34].copy_from_slice(&data[26..30]);
    }
    reverse[offset..offset + 2].copy_from_slice(&data[offset + 2..offset + 4]);
    reverse[offset + 2..offset + 4].copy_from_slice(&data[offset..offset + 2]);
    (data, reverse, key)
}

fn direction(loaded: &AyaUserspaceLoadedObject, key: &BpfTuplesKey) -> u8 {
    let mut value = vec![0; mem::size_of::<BpfUdpConnState>()];
    lookup_map_elem_bytes(map_fd(loaded, "udp_conn_state_map"), bytes(key), &mut value).unwrap();
    value[0]
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn expired_proxy_reply_does_not_reclassify_client_as_inbound() {
    let mut observations = Vec::new();
    for ipv6 in [false, true] {
        for outbound in [1, 2] {
            let mut loaded = loaded_with_timeout(Some(100_000_000));
            for name in ["tproxy_lan_ingress_l2", "tproxy_lan_egress_l2"] {
                load(&mut loaded, name);
            }
            // An explicit block fallback makes policy bypass distinguishable from
            // listener readiness, redirect, or an uninitialized routing table.
            let block = BpfMatchSet {
                kind: crate::MATCH_TYPE_FALLBACK,
                outbound,
                ..Default::default()
            };
            let routing = match loaded.ebpf.map("routing_map").unwrap() {
                Map::Array(data) => data.fd().as_fd().as_raw_fd(),
                _ => unreachable!(),
            };
            update_map_elem_bytes(routing, &0u32.to_ne_bytes(), bytes(&block)).unwrap();
            let (forward, reverse, key) = flow(ipv6);
            assert_eq!(
                run(&loaded, "tproxy_lan_ingress_l2", &forward, 0),
                if outbound == 1 { 2 } else { 7 }
            );
            assert_eq!(direction(&loaded, &key), 0);
            let state_fd = map_fd(&loaded, "udp_conn_state_map");
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while crate::count_map_entries_by_fd(state_fd).unwrap() != 0 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "real timer did not expire"
                );
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            // dae0_ifindex=1 in PARAM. A reply from that ingress must not create
            // an inbound ownership record after the original timer has expired.
            assert_eq!(run(&loaded, "tproxy_lan_egress_l2", &reverse, 1), u32::MAX);
            let recreated = crate::count_map_entries_by_fd(state_fd).unwrap();
            let action = run(&loaded, "tproxy_lan_ingress_l2", &forward, 0);
            let direction = direction(&loaded, &key);
            eprintln!(
                "real expiry, ipv6={ipv6}: reply_entries={recreated}, client_action={action}, direction={direction}"
            );
            observations.push((recreated, action, direction));
        }
    }
    assert_eq!(
        observations,
        vec![(0, 2, 0), (0, 7, 0), (0, 2, 0), (0, 7, 0)]
    );
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn ordinary_inbound_reply_keeps_direction_contract() {
    for ipv6 in [false, true] {
        let mut loaded = loaded_with_timeout(None);
        for name in ["tproxy_lan_ingress_l2", "tproxy_lan_egress_l2"] {
            load(&mut loaded, name);
        }
        let (forward, reverse, key) = flow(ipv6);
        // Identical packet bytes without dae0 ingress provenance remain an
        // ordinary incoming flow; neither addresses nor ports authenticate it.
        assert_eq!(run(&loaded, "tproxy_lan_egress_l2", &reverse, 0), u32::MAX);
        assert_eq!(direction(&loaded, &key), 1);
        assert_eq!(run(&loaded, "tproxy_lan_ingress_l2", &forward, 0), u32::MAX);
        assert_eq!(direction(&loaded, &key), 1);
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn proxy_reply_provenance_is_scoped_to_each_loaded_param_object() {
    for ipv6 in [false, true] {
        let mut objects = Vec::new();
        for expected in [0, 1, 7] {
            let mut loaded = loaded_with_dae0_ifindex(None, None, expected);
            load(&mut loaded, "tproxy_lan_egress_l2");
            objects.push((expected, loaded));
        }
        // All three objects stay alive: loading B does not revoke A's PARAM.
        for (expected, loaded) in &objects {
            let expected = *expected;
            let (_, reverse, mut key) = flow(ipv6);
            // Keep the same object alive while testing all metadata values;
            // independent tuples prevent prior state from masking insertion.
            for (index, ingress) in [0, 1, 7, 8].into_iter().enumerate() {
                let mut reply = reverse.clone();
                let offset = if ipv6 { 54 } else { 34 };
                let port = 2000 + index as u16;
                reply[offset + 2..offset + 4].copy_from_slice(&port.to_be_bytes());
                key.sport = port.to_be();
                assert_eq!(
                    run(loaded, "tproxy_lan_egress_l2", &reply, ingress),
                    u32::MAX
                );
                let trusted = expected != 0 && expected == ingress;
                let mut value = vec![0; mem::size_of::<BpfUdpConnState>()];
                let result = lookup_map_elem_bytes(
                    map_fd(loaded, "udp_conn_state_map"),
                    bytes(&key),
                    &mut value,
                );
                if trusted {
                    assert_eq!(
                        result.unwrap_err().raw_os_error(),
                        Some(libc::ENOENT),
                        "trusted proxy reply claimed inbound ownership"
                    );
                } else {
                    result.unwrap();
                    assert_eq!(value[0], 1);
                }
            }
        }
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn proxy_reply_preserves_existing_client_direction_and_proxy_policy() {
    for ipv6 in [false, true] {
        let mut loaded = loaded_with_timeout(None);
        for name in ["tproxy_lan_ingress_l2", "tproxy_lan_egress_l2"] {
            load(&mut loaded, name);
        }
        // Proxy policy must still redirect (TC_ACT_REDIRECT), whereas an
        // inbound ownership mistake would skip routing and return MAX.
        let proxy = BpfMatchSet {
            kind: crate::MATCH_TYPE_FALLBACK,
            outbound: 2,
            ..Default::default()
        };
        update_map_elem_bytes(
            map_fd(&loaded, "routing_map"),
            &0u32.to_ne_bytes(),
            bytes(&proxy),
        )
        .unwrap();
        let (forward, reverse, key) = flow(ipv6);
        assert_eq!(run(&loaded, "tproxy_lan_ingress_l2", &forward, 0), 7);
        assert_eq!(direction(&loaded, &key), 0);
        assert_eq!(run(&loaded, "tproxy_lan_egress_l2", &reverse, 1), u32::MAX);
        assert_eq!(direction(&loaded, &key), 0);
        assert_eq!(run(&loaded, "tproxy_lan_ingress_l2", &forward, 0), 7);
        assert_eq!(direction(&loaded, &key), 0);
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn ordinary_inbound_collision_cannot_replace_existing_client_ownership() {
    for ipv6 in [false, true] {
        let mut loaded = loaded_with_timeout(None);
        let ingress = "tproxy_lan_ingress_l2";
        let egress = "tproxy_lan_egress_l2";
        for name in [ingress, egress] {
            load(&mut loaded, name);
        }
        let block = BpfMatchSet {
            kind: crate::MATCH_TYPE_FALLBACK,
            outbound: 1,
            ..Default::default()
        };
        update_map_elem_bytes(
            map_fd(&loaded, "routing_map"),
            &0u32.to_ne_bytes(),
            bytes(&block),
        )
        .unwrap();
        let (forward, reverse, key) = flow(ipv6);
        assert_eq!(run(&loaded, ingress, &forward, 0), 2);
        assert_eq!(direction(&loaded, &key), 0);
        // This ordinary source differs from the object's dae0 PARAM=1.
        // A reverse packet may refresh the timer, but cannot transfer an
        // existing client's ownership or bypass an explicit block rule.
        assert_eq!(run(&loaded, egress, &reverse, 7), u32::MAX);
        assert_eq!(direction(&loaded, &key), 0);
        assert_eq!(run(&loaded, ingress, &forward, 0), 2);
        assert_eq!(direction(&loaded, &key), 0);
    }
}

#[test]
#[ignore = "kernel benchmark requires BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn udp_datapath_cost_by_direction_and_rule_depth() {
    for name in ["tproxy_lan_ingress_l2", "tproxy_wan_egress_l2"] {
        for ipv6 in [false, true] {
            for outbound in [0, 2] {
                for depth in [1u32, 16] {
                    let mut loaded = loaded_with_timeout(Some(5_000_000_000));
                    load(&mut loaded, name);
                    let route = map_fd(&loaded, "routing_map");
                    let handle = crate::ValidatedRuntimeMapHandle::open_by_id(
                        crate::map_info(route).unwrap().id,
                    )
                    .unwrap();
                    let update = crate::routing_maps::RoutingPolicyUpdate::begin(&handle).unwrap();
                    for index in 0..depth {
                        let rule = if index + 1 == depth {
                            BpfMatchSet {
                                kind: crate::MATCH_TYPE_FALLBACK,
                                outbound,
                                ..Default::default()
                            }
                        } else {
                            BpfMatchSet {
                                kind: dae_ebpf_abi::MATCH_TYPE_PORT,
                                outbound: 1,
                                ..Default::default()
                            }
                        };
                        update_map_elem_bytes(route, &index.to_ne_bytes(), bytes(&rule)).unwrap();
                    }
                    update.publish().unwrap();
                    if std::env::var_os("DAE_TEST_DYNAMIC_POLICY").is_some() {
                        publish_test_image(&loaded, depth, 2);
                    }
                    let program: &SchedClassifier =
                        loaded.ebpf.program(name).unwrap().try_into().unwrap();
                    let (mut data, _, _) = flow(ipv6);
                    let mut context = [0u32; 12];
                    context[10] = 1;
                    let port = if ipv6 { 54 } else { 34 };
                    let expected = if outbound == 2 { 7 } else { u32::MAX };
                    let mut samples = Vec::new();
                    for index in 0..256u16 {
                        data[port..port + 2].copy_from_slice(&(2000 + index).to_be_bytes());
                        let result = program
                            .test_run(TestRunOptions {
                                data_in: Some(&data),
                                ctx_in: Some(bytes(&context)),
                                ..Default::default()
                            })
                            .unwrap();
                        assert_eq!(result.return_value, expected, "{name} port index={index}");
                        samples.push(result.duration.as_nanos());
                    }
                    samples.sort_unstable();
                    let result = program
                        .test_run(TestRunOptions {
                            data_in: Some(&data),
                            ctx_in: Some(bytes(&context)),
                            repeat: 4096,
                            ..Default::default()
                        })
                        .unwrap();
                    let metrics = read_aya_udp_state_metrics(&loaded).unwrap();
                    assert_eq!(result.return_value, expected);
                    assert_eq!(metrics.state_created_total, 256);
                    assert_eq!(metrics.state_refresh_total, 4096);
                    assert_eq!(metrics.timer_init_failure_total, 0);
                    assert_eq!(metrics.timer_callback_failure_total, 0);
                    assert_eq!(metrics.timer_start_failure_total, 0);
                    eprintln!(
                        "PATH {name} ipv6={ipv6} outbound={outbound} depth={depth} action={} new_ns={} repeat_ns={} created={} refreshed={}",
                        result.return_value,
                        samples[128],
                        result.duration.as_nanos(),
                        metrics.state_created_total,
                        metrics.state_refresh_total
                    );
                }
            }
        }
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn active_udp_state_survives_repeated_expiry_then_reclaims_after_idle() {
    use std::time::{Duration, Instant};
    let mut loaded = loaded_with_timeout(Some(200_000_000));
    let name = "tproxy_lan_ingress_l2";
    load(&mut loaded, name);
    let (data, _, key) = flow(false);
    let fd = map_fd(&loaded, "udp_conn_state_map");
    for _ in 0..14 {
        run(&loaded, name, &data, 0);
        assert_eq!(direction(&loaded, &key), 0);
        std::thread::sleep(Duration::from_millis(45));
    }
    let m = read_aya_udp_state_metrics(&loaded).unwrap();
    assert_eq!((m.state_created_total, m.state_refresh_total), (1, 13));
    assert_eq!(m.timer_start_failure_total, 0);
    let by = Instant::now() + Duration::from_secs(2);
    while crate::count_map_entries_by_fd(fd).unwrap() != 0 {
        assert!(Instant::now() < by);
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn cached_udp_policy_observes_updates_and_packet_dependencies() {
    use crate::routing_maps::RoutingPolicyUpdate;
    use crate::{BpfDomainRouting, BpfRoutingResult, delete_map_elem_bytes};
    for (name, ipv6) in [
        ("tproxy_lan_ingress_l2", false),
        ("tproxy_wan_egress_l2", true),
    ] {
        let mut loaded = loaded_with_timeout(None);
        load(&mut loaded, name);
        let (mut data, _, key) = flow(ipv6);
        let state = map_fd(&loaded, "udp_conn_state_map");
        let routes = map_fd(&loaded, "routing_map");
        let policy =
            crate::ValidatedRuntimeMapHandle::open_by_id(crate::map_info(routes).unwrap().id)
                .unwrap();
        let domains = map_fd(&loaded, "domain_routing_map");
        let handoff = map_fd(&loaded, "routing_tuples_map");
        let fallback = BpfMatchSet {
            kind: crate::MATCH_TYPE_FALLBACK,
            outbound: 2,
            mark: 0xfedc_ba98,
            must: 1,
            ..Default::default()
        };
        let block = BpfMatchSet {
            outbound: 1,
            ..fallback
        };
        let write = |index: u32, rule: BpfMatchSet| {
            update_map_elem_bytes(routes, &index.to_ne_bytes(), bytes(&rule)).unwrap()
        };
        let publish = |first| {
            let update = RoutingPolicyUpdate::begin(&policy).unwrap();
            write(0, first);
            write(1, fallback);
            update.publish().unwrap();
        };
        let snapshot = || {
            let mut value = [0; mem::size_of::<BpfUdpConnState>()];
            lookup_map_elem_bytes(state, bytes(&key), &mut value).unwrap();
            let offset = mem::offset_of!(BpfUdpConnState, cached_route);
            u64::from_ne_bytes(value[offset..offset + 8].try_into().unwrap())
        };
        let invoke = |data: &[u8]| run(&loaded, name, data, 0);
        publish(fallback);
        assert_eq!(invoke(&data), 7);
        let cached = snapshot();
        assert_ne!(cached, 0);
        delete_map_elem_bytes(handoff, bytes(&key)).unwrap();
        assert_eq!(invoke(&data), 7);
        let mut result = [0; mem::size_of::<BpfRoutingResult>()];
        lookup_map_elem_bytes(handoff, bytes(&key), &mut result).unwrap();
        assert_eq!(&result[..4], &fallback.mark.to_ne_bytes());
        assert_eq!(result[mem::offset_of!(BpfRoutingResult, must)], 1);
        // Aborted publication disables old decisions until a new successful update.
        {
            let _aborted = RoutingPolicyUpdate::begin(&policy).unwrap();
            write(0, block);
        }
        assert_eq!(invoke(&data), 2);
        assert_eq!(snapshot(), cached);
        publish(block);
        assert_eq!(invoke(&data), 2);
        assert_ne!(snapshot(), cached);

        publish(BpfMatchSet {
            kind: crate::MATCH_TYPE_DOMAIN_SET,
            ..block
        });
        assert_eq!(invoke(&data), 7);
        let missing = snapshot();
        assert_eq!(invoke(&data), 7);
        let mut bitmap = BpfDomainRouting::default();
        for (bits, expected) in [(1, 2), (0, 7), (1, 2)] {
            bitmap.bitmap[0] = bits;
            update_map_elem_bytes(domains, bytes(&key.dip), bytes(&bitmap)).unwrap();
            assert_eq!(invoke(&data), expected);
        }
        delete_map_elem_bytes(domains, bytes(&key.dip)).unwrap();
        assert_eq!(invoke(&data), 7);
        assert_eq!(snapshot(), missing);

        let mut dscp = BpfMatchSet {
            kind: crate::MATCH_TYPE_DSCP,
            ..block
        };
        dscp.value[0] = 4;
        publish(dscp);
        assert_eq!(invoke(&data), 7);
        if ipv6 {
            data[14] |= 1;
        } else {
            data[15] = 4 << 2;
        }
        assert_eq!(invoke(&data), 2);
        assert_eq!(snapshot(), missing, "DSCP dependent paths must not publish");
        // A lower-priority dynamic rule must not inhibit a pure port decision.
        let mut port = BpfMatchSet {
            kind: crate::MATCH_TYPE_PORT,
            ..fallback
        };
        port.value[..2].copy_from_slice(&443u16.to_ne_bytes());
        port.value[2..4].copy_from_slice(&443u16.to_ne_bytes());
        let update = RoutingPolicyUpdate::begin(&policy).unwrap();
        write(0, port);
        write(1, dscp);
        update.publish().unwrap();
        assert_eq!(invoke(&data), 7);
        assert_ne!(snapshot(), missing);

        // Never wrap onto a live generation when all tags have been used.
        let mut exhausted = BpfMatchSet::default();
        exhausted.value[..4]
            .copy_from_slice(&dae_ebpf_abi::ROUTING_POLICY_MAX_GENERATION.to_ne_bytes());
        write(dae_ebpf_abi::ROUTING_POLICY_SLOT, exhausted);
        publish(block);
        assert_eq!(invoke(&data), 2);
        write(0, fallback);
        assert_eq!(invoke(&data), 7);
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn udp_domain_cache_checks_the_exact_word_and_falls_back_across_words() {
    use crate::routing_maps::RoutingPolicyUpdate;
    use crate::{BpfDomainRouting, BpfRoutingResult};
    let name = "tproxy_lan_ingress_l2";
    let mut loaded = loaded_with_timeout(None);
    load(&mut loaded, name);
    let (packet, _, key) = flow(false);
    let routing = map_fd(&loaded, "routing_map");
    let policy =
        crate::ValidatedRuntimeMapHandle::open_by_id(crate::map_info(routing).unwrap().id).unwrap();
    let domains = map_fd(&loaded, "domain_routing_map");
    let handoff = map_fd(&loaded, "routing_tuples_map");
    let write = |index: u32, rule: BpfMatchSet| {
        update_map_elem_bytes(routing, &index.to_ne_bytes(), bytes(&rule)).unwrap();
    };
    let block = BpfMatchSet {
        kind: crate::MATCH_TYPE_DOMAIN_SET,
        outbound: 1,
        ..Default::default()
    };
    let proxy = BpfMatchSet {
        kind: crate::MATCH_TYPE_FALLBACK,
        outbound: 2,
        mark: 0xfedc_ba98,
        must: 1,
        ..Default::default()
    };
    let update = RoutingPolicyUpdate::begin(&policy).unwrap();
    for i in 0..32 {
        write(
            i,
            BpfMatchSet {
                kind: crate::MATCH_TYPE_PORT,
                ..block
            },
        );
    }
    write(32, block);
    write(33, proxy);
    update.publish().unwrap();
    let check = |first, second, expected| {
        let mut bitmap = BpfDomainRouting::default();
        bitmap.bitmap[0] = first;
        bitmap.bitmap[1] = second;
        update_map_elem_bytes(domains, bytes(&key.dip), bytes(&bitmap)).unwrap();
        for _ in 0..2 {
            assert_eq!(run(&loaded, name, &packet, 0), expected);
            if expected == 7 {
                let mut result = [0; mem::size_of::<BpfRoutingResult>()];
                lookup_map_elem_bytes(handoff, bytes(&key), &mut result).unwrap();
                assert_eq!(&result[..4], &proxy.mark.to_ne_bytes());
                assert_eq!(result[mem::offset_of!(BpfRoutingResult, must)], 1);
            }
        }
    };
    check(1, 0, 7);
    let mut state = [0; mem::size_of::<BpfUdpConnState>()];
    lookup_map_elem_bytes(
        map_fd(&loaded, "udp_conn_state_map"),
        bytes(&key),
        &mut state,
    )
    .unwrap();
    let offset = mem::offset_of!(BpfUdpConnState, domain_rule);
    assert_eq!(
        u16::from_ne_bytes(state[offset..offset + 2].try_into().unwrap()),
        (1 << 10) | 33
    );
    check(0, 1, 2);
    check(0, 0, 7);
    // Two domain words now contribute. Changing the earlier word alone
    // must immediately invalidate the fallback decision.
    let update = RoutingPolicyUpdate::begin(&policy).unwrap();
    write(0, block);
    update.publish().unwrap();
    check(0, 0, 7);
    check(1, 0, 2);
    check(0, 0, 7);
}

#[test]
#[ignore = "requires BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn dynamic_udp_policy_keeps_domain_bit_when_rules_move_across_words() {
    let name = "tproxy_lan_ingress_l2";
    let mut loaded = loaded_with_timeout(None);
    load(&mut loaded, name);
    let (packet, _, key) = flow(false);
    let domains = map_fd(&loaded, "domain_routing_map");
    let write = |index: u32, kind, outbound, ordinal: u32| {
        let mut rule = BpfMatchSet {
            kind,
            outbound,
            ..Default::default()
        };
        rule.value[..4].copy_from_slice(&ordinal.to_ne_bytes());
        update_map_elem_bytes(
            map_fd(&loaded, "routing_map"),
            &index.to_ne_bytes(),
            bytes(&rule),
        )
        .unwrap();
    };
    let mut bitmap = crate::BpfDomainRouting::default();
    bitmap.bitmap[0] = 1;
    update_map_elem_bytes(domains, bytes(&key.dip), bytes(&bitmap)).unwrap();
    let expect = |action| {
        // Check both initial evaluation and the cached decision on this tuple.
        for _ in 0..2 {
            assert_eq!(run(&loaded, name, &packet, 0), action);
        }
    };
    write(0, crate::MATCH_TYPE_DOMAIN_SET, 2, 1);
    write(1, crate::MATCH_TYPE_FALLBACK, 1, 0);
    publish_test_image(&loaded, 2, 2);
    expect(7);

    // The same domain now blocks at row 32. Its DNS bit is still zero.
    for i in 0..32 {
        write(i, crate::MATCH_TYPE_PORT, 2, 0);
    }
    write(32, crate::MATCH_TYPE_DOMAIN_SET, 1, 1);
    write(33, crate::MATCH_TYPE_FALLBACK, 2, 0);
    publish_test_image(&loaded, 34, 3);
    expect(2);
    bitmap.bitmap[0] = 0;
    bitmap.bitmap[1] = 1;
    update_map_elem_bytes(domains, bytes(&key.dip), bytes(&bitmap)).unwrap();
    expect(7);
}

fn publish_test_image(loaded: &AyaUserspaceLoadedObject, depth: u32, generation: u32) {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let mut image = vec![0u8; 24 * (crate::MAX_MATCH_SET_LEN + 1)];
    image[..4].copy_from_slice(&generation.to_ne_bytes());
    image[4..8].copy_from_slice(&depth.to_ne_bytes());
    image[8..12].copy_from_slice(&1u32.to_ne_bytes());
    for (index, rule) in image
        .chunks_exact_mut(24)
        .skip(1)
        .take(depth as usize)
        .enumerate()
    {
        lookup_map_elem_bytes(
            map_fd(loaded, "routing_map"),
            &(index as u32).to_ne_bytes(),
            rule,
        )
        .unwrap();
    }
    let args = [2u32, 4, image.len() as u32, 1, 0];
    // SAFETY: BPF_MAP_CREATE consumes the array of five initialized fields.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            0,
            args.as_ptr(),
            std::mem::size_of_val(&args),
        )
    };
    assert!(fd >= 0, "{}", std::io::Error::last_os_error());
    // SAFETY: a successful create returns a new descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    update_map_elem_bytes(fd.as_raw_fd(), &[0; 4], &image).unwrap();
    update_map_elem_bytes(
        map_fd(loaded, "active_policy"),
        &[0; 4],
        &fd.as_raw_fd().to_ne_bytes(),
    )
    .unwrap();
}

#[test]
#[ignore = "native test for the expanded outer map"]
fn dynamic_policy_uses_all_twelve_slot_bits() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let mut loaded = loaded_with_timeout(None);
    let name = "tproxy_lan_ingress_l2";
    load(&mut loaded, name);
    let (pkt, _, key) = flow(false);
    assert_eq!(dae_ebpf_abi::MAX_LPM_NUM, 2056);
    let outer = map_fd(&loaded, "lpm_array_map");
    let routes = map_fd(&loaded, "routing_map");
    let mut rule = BpfMatchSet {
        kind: dae_ebpf_abi::MATCH_TYPE_IP_SET,
        outbound: 1,
        ..Default::default()
    };
    let fallback = BpfMatchSet {
        kind: crate::MATCH_TYPE_FALLBACK,
        outbound: 2,
        ..Default::default()
    };
    update_map_elem_bytes(routes, &1u32.to_ne_bytes(), bytes(&fallback)).unwrap();
    for (i, slot) in [7u32, 2047, 2048, 2055, 2056].into_iter().enumerate() {
        let args = [11u32, 20, 4, dae_ebpf_abi::MAX_LPM_SIZE, 1];
        // SAFETY: the array holds the initialized map creation fields.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                0,
                args.as_ptr(),
                std::mem::size_of_val(&args),
            )
        };
        assert!(fd >= 0);
        // SAFETY: successful BPF_MAP_CREATE returns a newly owned fd.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        if slot != 7 {
            let mut ip = [0u8; 20];
            ip[..4].copy_from_slice(&128u32.to_ne_bytes());
            ip[4..].copy_from_slice(bytes(&key.dip));
            update_map_elem_bytes(fd.as_raw_fd(), &ip, &1u32.to_ne_bytes()).unwrap();
        }
        let r = update_map_elem_bytes(outer, &slot.to_ne_bytes(), &fd.as_raw_fd().to_ne_bytes());
        if slot == 2056 {
            assert!(r.is_err());
            println!("slot {slot} out of range");
            continue;
        }
        r.unwrap();
        rule.value[..4].copy_from_slice(&slot.to_ne_bytes());
        update_map_elem_bytes(routes, &0u32.to_ne_bytes(), bytes(&rule)).unwrap();
        publish_test_image(&loaded, 2, 2 + i as u32);
        for _ in 0..2 {
            let actual = run(&loaded, name, &pkt, 0);
            assert_eq!(actual, if slot == 7 { 7 } else { 2 }, "slot {slot}");
            println!("slot {slot} action {actual}");
        }
    }
}
