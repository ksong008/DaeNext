//! Protocol isolation at both redirect lookup boundaries, with real kernel maps.
use super::listener_lifecycle_tests::{bytes, load, loaded_with_profile, map_fd};
use super::*;
use crate::BpfMatchSet;
use crate::runtime_maps::update_map_elem_bytes;
use aya::programs::{TestRun, TestRunOptions};

fn run(loaded: &AyaUserspaceLoadedObject, name: &str, data: &[u8]) -> u32 {
    let mut context = [0u32; 12];
    context[10] = 1;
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

fn packet(ipv6: bool, proto: u8) -> (Vec<u8>, Vec<u8>) {
    let (mut forward, mut reverse, _) = super::udp_direction_tests::flow(ipv6);
    for data in [&mut forward, &mut reverse] {
        data[if ipv6 { 20 } else { 23 }] = proto;
        if proto == 6 {
            let offset = if ipv6 { 54 } else { 34 };
            data[offset + 4..offset + 8].fill(0);
            data[offset + 12] = 0x50;
            data[offset + 13] = 2;
        }
    }
    (forward, reverse)
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn low_memory_protocol_churn_cannot_evict_the_other_protocol_at_either_boundary() {
    for ipv6 in [false, true] {
        for churn_protocol in [6, 17] {
            let mut loaded = loaded_with_profile(None, Some(crate::RuntimeMapProfile::LowMemory));
            for name in [
                "tproxy_lan_ingress_l2",
                "tproxy_dae0peer_ingress",
                "tproxy_dae0_ingress",
            ] {
                load(&mut loaded, name);
            }
            for name in ["redirect_track", "redirect_udp"] {
                assert_eq!(
                    crate::map_info(map_fd(&loaded, name)).unwrap().max_entries,
                    16_384
                );
            }
            let fallback = BpfMatchSet {
                kind: crate::MATCH_TYPE_FALLBACK,
                outbound: 2,
                ..Default::default()
            };
            update_map_elem_bytes(
                map_fd(&loaded, "routing_map"),
                &0u32.to_ne_bytes(),
                bytes(&fallback),
            )
            .unwrap();
            let (tcp, tcp_reply) = packet(ipv6, 6);
            let (udp, udp_reply) = packet(ipv6, 17);
            for data in [&tcp, &udp] {
                assert_eq!(run(&loaded, "tproxy_lan_ingress_l2", data), 7);
                assert_eq!(run(&loaded, "tproxy_dae0peer_ingress", data), 2); // reaches unpublished listener
            }
            let (mut churn, _) = packet(ipv6, churn_protocol);
            // Overflow the TCP LRU, or fill the UDP hash up to its limit
            // including the first mapping. Both must preserve the other pool.
            let churn_count: u16 = if churn_protocol == 6 { 24_576 } else { 16_383 };
            for sequence in 0..churn_count {
                let offset = if ipv6 { 36 } else { 28 };
                churn[offset..offset + 2].copy_from_slice(&(sequence + 256).to_be_bytes());
                assert_eq!(run(&loaded, "tproxy_lan_ingress_l2", &churn), 7);
                assert_eq!(run(&loaded, "tproxy_dae0peer_ingress", &churn), 2);
            }
            let (protected, protected_reply, first, first_reply) = if churn_protocol == 6 {
                (&udp, &udp_reply, &tcp, &tcp_reply)
            } else {
                (&tcp, &tcp_reply, &udp, &udp_reply)
            };
            assert_eq!(run(&loaded, "tproxy_dae0peer_ingress", protected), 2);
            run(&loaded, "tproxy_dae0_ingress", protected_reply);
            let isolated = read_aya_tproxy_metrics(&loaded).unwrap();
            assert_eq!(isolated.redirect_peer_lookup_miss_total, 0);
            assert_eq!(isolated.redirect_return_lookup_miss_total, 0);
            // Only TCP is an LRU. The original UDP mapping must survive.
            assert_eq!(run(&loaded, "tproxy_dae0peer_ingress", first), 2);
            run(&loaded, "tproxy_dae0_ingress", first_reply);
            let pressure = read_aya_tproxy_metrics(&loaded).unwrap();
            let misses = u64::from(churn_protocol == 6);
            assert_eq!(pressure.redirect_peer_lookup_miss_total, misses);
            assert_eq!(pressure.redirect_return_lookup_miss_total, misses);
            assert_eq!(pressure.redirect_track_update_failure_total, 0);
            assert_eq!(run(&loaded, "tproxy_lan_ingress_l2", first), 7);
            assert_eq!(run(&loaded, "tproxy_dae0peer_ingress", first), 2);
            let repaired = read_aya_tproxy_metrics(&loaded).unwrap();
            assert_eq!(repaired.redirect_peer_lookup_miss_total, misses);
            eprintln!(
                "ipv6={ipv6}, churn={churn_protocol}: isolated={isolated:?}, same-protocol pressure={pressure:?}"
            );
        }
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn redirect_pools_preserve_single_protocol_capacity_for_every_profile() {
    let default = loaded_with_profile(None, None);
    for name in ["redirect_track", "redirect_udp"] {
        assert_eq!(
            crate::map_info(map_fd(&default, name)).unwrap().max_entries,
            131_072
        );
    }
    drop(default);
    for (profile, capacity) in [
        (crate::RuntimeMapProfile::LowMemory, 16_384),
        (crate::RuntimeMapProfile::Balanced, 65_536),
        (crate::RuntimeMapProfile::HighPerformance, 131_072),
    ] {
        for ipv6 in [false, true] {
            for protocol in [6, 17] {
                let mut loaded = loaded_with_profile(None, Some(profile));
                for name in [
                    "tproxy_lan_ingress_l2",
                    "tproxy_dae0peer_ingress",
                    "tproxy_dae0_ingress",
                ] {
                    load(&mut loaded, name);
                }
                for name in ["redirect_track", "redirect_udp"] {
                    let fd = map_fd(&loaded, name);
                    let map = crate::map_info(fd).unwrap();
                    let dynamic = name == "redirect_udp";
                    assert_eq!(map.max_entries, capacity);
                    assert_eq!(map.flags, u32::from(dynamic));
                    eprintln!(
                        "{profile:?} {name}: {}",
                        std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap()
                    );
                }
                let fallback = BpfMatchSet {
                    kind: crate::MATCH_TYPE_FALLBACK,
                    outbound: 2,
                    ..Default::default()
                };
                update_map_elem_bytes(
                    map_fd(&loaded, "routing_map"),
                    &0u32.to_ne_bytes(),
                    bytes(&fallback),
                )
                .unwrap();
                // Delay all peer/return lookups. Vary both ports so even
                // the high-performance profile never reuses a tuple.
                let count = if protocol == 17 {
                    capacity
                } else {
                    capacity * 3 / 4
                };
                let (mut forward, mut reverse) = packet(ipv6, protocol);
                let offset = if ipv6 { 54 } else { 34 };
                let set_ports = |data: &mut [u8], sequence: u32, reply: bool| {
                    let src = (10240 + sequence % 16384) as u16;
                    let dst = (19411 + sequence / 16384) as u16;
                    let (a, b) = if reply { (dst, src) } else { (src, dst) };
                    data[offset..offset + 2].copy_from_slice(&a.to_be_bytes());
                    data[offset + 2..offset + 4].copy_from_slice(&b.to_be_bytes());
                };
                for sequence in 0..count {
                    set_ports(&mut forward, sequence, false);
                    assert_eq!(run(&loaded, "tproxy_lan_ingress_l2", &forward), 7);
                }
                for sequence in 0..count {
                    set_ports(&mut forward, sequence, false);
                    set_ports(&mut reverse, sequence, true);
                    assert_eq!(run(&loaded, "tproxy_dae0peer_ingress", &forward), 2);
                    run(&loaded, "tproxy_dae0_ingress", &reverse);
                }
                let metrics = read_aya_tproxy_metrics(&loaded).unwrap();
                assert_eq!(metrics.redirect_peer_lookup_miss_total, 0);
                assert_eq!(metrics.redirect_return_lookup_miss_total, 0);
                assert_eq!(metrics.redirect_track_update_failure_total, 0);
                assert_eq!(metrics.listener_not_ready_total, u64::from(count));
                eprintln!(
                    "{profile:?} ipv6={ipv6} protocol={protocol}: {count} delayed lookups preserved"
                );
            }
        }
    }
}

#[test]
#[ignore = "requires kernel BPF access, DAE_TEST_NATIVE_BPF_OBJECT and the 120s proxy idle floor"]
fn udp_reply_outlives_direction_state_and_releases_idle_capacity() {
    use std::time::{Duration, Instant};
    let mut loaded = loaded_with_profile(
        Some(1_000_000_000),
        Some(crate::RuntimeMapProfile::LowMemory),
    );
    let forward = "tproxy_lan_ingress_l2";
    let reply = "tproxy_dae0_ingress";
    load(&mut loaded, forward);
    load(&mut loaded, reply);
    let fallback = BpfMatchSet {
        kind: crate::MATCH_TYPE_FALLBACK,
        outbound: 2,
        ..Default::default()
    };
    update_map_elem_bytes(
        map_fd(&loaded, "routing_map"),
        &0u32.to_ne_bytes(),
        bytes(&fallback),
    )
    .unwrap();
    let entries = |name: &str| crate::count_map_entries_by_fd(map_fd(&loaded, name)).unwrap();
    let (mut a, b) = packet(false, 17);
    let capacity = crate::map_info(map_fd(&loaded, "redirect_udp"))
        .unwrap()
        .max_entries;
    let start = Instant::now();
    for i in 0..capacity {
        a[34..36].copy_from_slice(&(1234 + i as u16).to_be_bytes());
        assert_eq!(run(&loaded, forward, &a), 7);
    }
    let wait_for = |name: &str, count, deadline| {
        while entries(name) != count {
            assert!(
                start.elapsed() < Duration::from_secs(deadline),
                "{name} did not reach {count}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    wait_for("udp_conn_state_map", 0, 10);
    assert_eq!(entries("redirect_udp"), u64::from(capacity));
    // A new direction may reuse an older, still-live reply mapping.
    // Even at capacity the NOEXIST collision must refresh that mapping.
    a[34..36].copy_from_slice(&1234_u16.to_be_bytes());
    assert_eq!(run(&loaded, forward, &a), 7);
    assert_eq!(entries("redirect_udp"), u64::from(capacity));
    // A full redirect table must not silently evict the first flow.
    a[34..36].copy_from_slice(&30000_u16.to_be_bytes());
    assert_eq!(run(&loaded, forward, &a), 2);
    assert_eq!(
        read_aya_tproxy_metrics(&loaded)
            .unwrap()
            .redirect_track_update_failure_total,
        1
    );

    std::thread::sleep(Duration::from_secs(15).saturating_sub(start.elapsed()));
    run(&loaded, reply, &b);
    assert_eq!(
        read_aya_tproxy_metrics(&loaded)
            .unwrap()
            .redirect_return_lookup_miss_total,
        0
    );
    assert_eq!(entries("udp_conn_state_map"), 0);
    // A single downstream packet must preserve only its own mapping.
    std::thread::sleep(Duration::from_secs(120).saturating_sub(start.elapsed()));
    wait_for("redirect_udp", 1, 132);
    wait_for("redirect_udp", 0, 148);
    assert_eq!(run(&loaded, forward, &a), 7);
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn udp_proxy_and_upstream_have_separate_direction_records() {
    use crate::RuntimeMapProfile::*;
    for profile in [LowMemory, Balanced, HighPerformance] {
        let mut loaded = loaded_with_profile(None, Some(profile));
        let client = "tproxy_lan_ingress_l2";
        let upstream = "tproxy_wan_ingress_l2";
        load(&mut loaded, client);
        load(&mut loaded, upstream);
        let fallback = BpfMatchSet {
            kind: crate::MATCH_TYPE_FALLBACK,
            outbound: 2,
            ..Default::default()
        };
        update_map_elem_bytes(
            map_fd(&loaded, "routing_map"),
            &0u32.to_ne_bytes(),
            bytes(&fallback),
        )
        .unwrap();
        let redirects = map_fd(&loaded, "redirect_udp");
        let state = map_fd(&loaded, "udp_conn_state_map");
        let budget = crate::map_info(redirects).unwrap().max_entries;
        let state_limit = crate::map_info(state).unwrap().max_entries;
        let memory = || {
            std::fs::read_to_string(format!("/proc/self/fdinfo/{state}"))
                .unwrap()
                .lines()
                .find_map(|row| row.strip_prefix("memlock:"))
                .unwrap()
                .trim()
                .parse::<u64>()
                .unwrap()
        };
        let idle = memory();
        let (mut a, mut b) = packet(false, 17);
        // Independent outer transport socket. Its reverse tuple must not
        // collide with the client's transparent proxy tuple.
        b[29] = 3;
        for i in 0..budget {
            let src = (20000 + (i % 16384) as u16).to_be_bytes();
            let dst = (19411 + (i / 16384) as u16).to_be_bytes();
            a[34..36].copy_from_slice(&src);
            a[36..38].copy_from_slice(&dst);
            b[34..36].copy_from_slice(&dst);
            b[36..38].copy_from_slice(&src);
            assert_eq!(run(&loaded, client, &a), 7);
            assert_eq!(run(&loaded, upstream, &b), u32::MAX);
        }
        let n = crate::count_map_entries_by_fd(state).unwrap();
        let m = crate::count_map_entries_by_fd(redirects).unwrap();
        eprintln!(
            "PAIR {profile:?} replies={budget} state={state_limit} admitted={budget} used={n} mapped={m} idle={idle} full={}",
            memory()
        );
        assert_eq!(n, u64::from(budget) * 2);
        assert_eq!(m, u64::from(budget));
        assert_eq!(n, u64::from(state_limit));
        assert_eq!(
            read_aya_udp_state_metrics(&loaded)
                .unwrap()
                .insert_failure_total,
            0
        );
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn udp_handoff_republishes_after_policy_change_and_eviction() {
    use crate::BpfRoutingResult;
    use crate::runtime_maps::{delete_map_elem_bytes, lookup_map_elem_bytes};
    for name in ["tproxy_lan_ingress_l2", "tproxy_wan_egress_l2"] {
        let mut loaded = loaded_with_profile(None, Some(crate::RuntimeMapProfile::LowMemory));
        load(&mut loaded, name);
        let fd = map_fd(&loaded, "routing_tuples_map");
        let (a, _, key) = super::udp_direction_tests::flow(false);
        for (mark, evict) in [(12, false), (12, false), (25, false), (25, true)] {
            let rule = BpfMatchSet {
                kind: crate::MATCH_TYPE_FALLBACK,
                outbound: 2,
                mark,
                ..Default::default()
            };
            update_map_elem_bytes(
                map_fd(&loaded, "routing_map"),
                &0u32.to_ne_bytes(),
                bytes(&rule),
            )
            .unwrap();
            if evict {
                delete_map_elem_bytes(fd, bytes(&key)).unwrap();
            }
            assert_eq!(run(&loaded, name, &a), 7);
            let mut value = [0u8; size_of::<BpfRoutingResult>()];
            lookup_map_elem_bytes(fd, bytes(&key), &mut value).unwrap();
            assert_eq!(&value[..4], &mark.to_ne_bytes());
        }
    }
}
