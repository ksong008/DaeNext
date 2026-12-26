//! Protocol isolation at both redirect lookup boundaries, with real kernel maps.
use super::listener_lifecycle_tests::{bytes, load, loaded_with_profile, map_fd};
use super::udp_timer_capacity_tests::pressure_row;
use super::*;
use crate::BpfMatchSet;
use crate::runtime_maps::update_map_elem_bytes;
use aya::programs::{TestRun, TestRunOptions};

#[path = "redirect_pressure/direct_tcp.rs"]
mod direct_tcp;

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
                if churn_protocol == 17 && sequence >= 16_383 - 64 {
                    // Fill the final 1/256 using DNS. The first UDP flow already owns a slot.
                    let port = if ipv6 { 56 } else { 36 };
                    churn[port..port + 2].copy_from_slice(&53u16.to_be_bytes());
                }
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
                    let dst = if protocol == 17 && sequence >= capacity - (capacity >> 8) {
                        53
                    } else {
                        (19411 + sequence / 16384) as u16
                    };
                    let (a, b) = if reply { (dst, src) } else { (src, dst) };
                    data[offset..offset + 2].copy_from_slice(&a.to_be_bytes());
                    data[offset + 2..offset + 4].copy_from_slice(&b.to_be_bytes());
                };
                for sequence in 0..count {
                    set_ports(&mut forward, sequence, false);
                    assert_eq!(run(&loaded, "tproxy_lan_ingress_l2", &forward), 7);
                }
                if protocol == 17 {
                    let row = pressure_row(&loaded, 1);
                    assert_eq!(row.capacity, capacity);
                    assert_eq!(row.pending, 0);
                    assert_eq!(row.occupied(), capacity);
                    assert_eq!(row.peak, u64::from(capacity));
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
        if i == capacity - (capacity >> 8) {
            // Ordinary new flows stop at the DNS reserve. Only a real miss
            // counts as a failed redirect, even after the direction expires.
            a[34..36].copy_from_slice(&30001u16.to_be_bytes());
            assert_eq!(run(&loaded, forward, &a), 2);
            assert_eq!(pressure_row(&loaded, 1).reserved_rejects, 1);
            a[36..38].copy_from_slice(&53u16.to_be_bytes());
        }
        a[34..36].copy_from_slice(&(1234 + i as u16).to_be_bytes());
        assert_eq!(run(&loaded, forward, &a), 7);
    }
    a[36..38].copy_from_slice(&443u16.to_be_bytes());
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
    // At capacity the lookup after denied admission must refresh that mapping.
    a[34..36].copy_from_slice(&1234_u16.to_be_bytes());
    assert_eq!(run(&loaded, forward, &a), 7);
    assert_eq!(entries("redirect_udp"), u64::from(capacity));
    assert_eq!(pressure_row(&loaded, 1).reserved_rejects, 1);
    // A full redirect table must not silently evict the first flow.
    a[34..36].copy_from_slice(&30000_u16.to_be_bytes());
    assert_eq!(run(&loaded, forward, &a), 2);
    assert_eq!(
        read_aya_tproxy_metrics(&loaded)
            .unwrap()
            .redirect_track_update_failure_total,
        2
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
    let row = pressure_row(&loaded, 1);
    assert_eq!(row.charged, 0);
    assert_eq!(row.pending, 0);
    assert_eq!(row.expired, u64::from(capacity));
    assert_eq!(row.reserved_rejects, 2);
    assert_eq!(row.peak, u64::from(capacity));
    assert_eq!(run(&loaded, forward, &a), 7);
    assert_eq!(pressure_row(&loaded, 1).occupied(), 1);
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
            // Both the client and reversed upstream tuple use this destination.
            // Fill the DNS reserve in both maps with port 53, as in the capacity test.
            let dst = if i >= budget - (budget >> 8) {
                53u16
            } else {
                19411 + (i / 16384) as u16
            }
            .to_be_bytes();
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

fn udp_proxy() -> AyaUserspaceLoadedObject {
    let mut loaded = loaded_with_profile(None, Some(crate::RuntimeMapProfile::LowMemory));
    for name in ["tproxy_lan_ingress_l2", "tproxy_dae0_ingress"] {
        load(&mut loaded, name);
    }
    let route = BpfMatchSet {
        kind: crate::MATCH_TYPE_FALLBACK,
        outbound: 2,
        ..Default::default()
    };
    update_map_elem_bytes(
        map_fd(&loaded, "routing_map"),
        &0u32.to_ne_bytes(),
        bytes(&route),
    )
    .unwrap();
    loaded
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn concurrent_udp_redirect_creation_preserves_every_forward_and_reply() {
    use std::sync::Barrier;
    for ipv6 in [false, true] {
        let loaded = udp_proxy();
        let forward: &SchedClassifier = loaded
            .ebpf
            .program("tproxy_lan_ingress_l2")
            .unwrap()
            .try_into()
            .unwrap();
        let reply: &SchedClassifier = loaded
            .ebpf
            .program("tproxy_dae0_ingress")
            .unwrap()
            .try_into()
            .unwrap();
        const FLOWS: u16 = 2048;
        let barrier = Barrier::new(4);
        let failures = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..4)
                .map(|_| {
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let (mut a, mut b) = packet(ipv6, 17);
                        let off = if ipv6 { 54 } else { 34 };
                        let mut context = [0u32; 12];
                        context[10] = 1;
                        let mut failed = 0;
                        for i in 0..FLOWS {
                            let sport = (1234 + i).to_be_bytes();
                            a[off..off + 2].copy_from_slice(&sport);
                            b[off + 2..off + 4].copy_from_slice(&sport);
                            // Synchronize each new tuple, not just worker startup.
                            barrier.wait();
                            for (program, data) in [(forward, &a), (reply, &b)] {
                                let result = program.test_run(TestRunOptions {
                                    data_in: Some(data),
                                    ctx_in: Some(bytes(&context)),
                                    ..Default::default()
                                });
                                if !matches!(result, Ok(run) if run.return_value == 7) {
                                    failed += 1;
                                }
                            }
                        }
                        failed
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .sum::<usize>()
        });
        let metrics = read_aya_tproxy_metrics(&loaded).unwrap();
        let state = read_aya_udp_state_metrics(&loaded).unwrap();
        eprintln!("ipv6={ipv6} failures={failures} redirect={metrics:?} direction={state:?}");
        assert_eq!(failures, 0);
        assert_eq!(metrics.redirect_track_update_failure_total, 0);
        assert_eq!(metrics.redirect_return_lookup_miss_total, 0);
        assert_eq!(state.state_created_total, u64::from(FLOWS));
        for index in [0, 1] {
            let row = pressure_row(&loaded, index);
            assert_eq!(row.pending, 0);
            assert_eq!(row.occupied(), u32::from(FLOWS));
            assert_eq!(row.peak, u64::from(FLOWS));
            assert_eq!(row.other_errors, 0);
        }
        assert_eq!(
            state.timer_init_failure_total
                + state.timer_callback_failure_total
                + state.timer_start_failure_total,
            0
        );
        assert_eq!(
            crate::count_map_entries_by_fd(map_fd(&loaded, "redirect_udp")).unwrap(),
            u64::from(FLOWS)
        );
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn visible_udp_redirect_can_be_initialized_from_either_direction() {
    use crate::runtime_maps::lookup_map_elem_bytes;
    use dae_ebpf_abi::BpfUdpRedirect;
    for ipv6 in [false, true] {
        let loaded = udp_proxy();
        let (a, b, t) = super::udp_direction_tests::flow(ipv6);
        let key = crate::BpfRedirectKey {
            sip: t.sip,
            dip: t.dip,
            sport: t.sport,
            dport: t.dport,
            l4proto: 17,
            abi_version: crate::REDIRECT_TRACK_ABI_VERSION,
            padding: [0; 2],
            generation: (99u64 << 32) | 1,
        };
        let fd = map_fd(&loaded, "redirect_udp");
        assert_eq!(run(&loaded, "tproxy_lan_ingress_l2", &a), 7);
        let mut value = vec![0u8; size_of::<BpfUdpRedirect>()];
        lookup_map_elem_bytes(fd, bytes(&key), &mut value).unwrap();
        // The entry prefix is fully initialized by the forward path.
        let entry = unsafe {
            value
                .as_ptr()
                .cast::<crate::BpfRedirectEntry>()
                .read_unaligned()
        };
        // Recreate the exact NOEXIST snapshot before the inserting CPU can arm it.
        for (name, data) in [("tproxy_dae0_ingress", &b), ("tproxy_lan_ingress_l2", &a)] {
            let initial = BpfUdpRedirect {
                entry,
                ..Default::default()
            };
            update_map_elem_bytes(fd, bytes(&key), bytes(&initial)).unwrap();
            assert_eq!(run(&loaded, name, data), 7, "{name}");
            lookup_map_elem_bytes(fd, bytes(&key), &mut value).unwrap();
            let start = std::mem::offset_of!(BpfUdpRedirect, last_seen_ns);
            let stamp = u64::from_ne_bytes(value[start..start + 8].try_into().unwrap());
            assert_ne!(stamp, 0);
            assert_ne!(stamp, u64::MAX);
            assert_eq!(run(&loaded, "tproxy_dae0_ingress", &b), 7);
        }
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn active_udp_direction_hands_the_reply_to_its_own_timer() {
    use crate::runtime_maps::lookup_map_elem_bytes;
    use dae_ebpf_abi::BpfUdpConnState;
    use std::time::{Duration, Instant};

    for (name, ipv6) in [
        ("tproxy_lan_ingress_l2", false),
        ("tproxy_wan_egress_l2", true),
    ] {
        let mut loaded =
            loaded_with_profile(Some(500_000_000), Some(crate::RuntimeMapProfile::LowMemory));
        load(&mut loaded, name);
        let route = BpfMatchSet {
            kind: crate::MATCH_TYPE_FALLBACK,
            outbound: 2,
            ..Default::default()
        };
        update_map_elem_bytes(
            map_fd(&loaded, "routing_map"),
            &0u32.to_ne_bytes(),
            bytes(&route),
        )
        .unwrap();
        let direction = map_fd(&loaded, "udp_conn_state_map");
        let replies = map_fd(&loaded, "redirect_udp");
        let (a, _, tuple) = super::udp_direction_tests::flow(ipv6);
        let wakeup = || {
            let mut value = [0; size_of::<BpfUdpConnState>()];
            lookup_map_elem_bytes(direction, bytes(&tuple), &mut value).unwrap();
            value[std::mem::offset_of!(BpfUdpConnState, reply_wakeup)]
        };
        assert_eq!(run(&loaded, name, &a), 7);
        assert_eq!(wakeup(), BpfUdpConnState::WAKEUP_SHARED);

        // Keep the direction live across its first wakeup. The callback
        // must detach the reply even when the direction itself is rearmed.
        let by = Instant::now() + Duration::from_secs(5);
        while wakeup() != BpfUdpConnState::WAKEUP_CLOSED {
            assert!(Instant::now() < by);
            std::thread::sleep(Duration::from_millis(40));
            assert_eq!(run(&loaded, name, &a), 7);
        }
        while crate::count_map_entries_by_fd(direction).unwrap() != 0 {
            assert!(Instant::now() < by);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(crate::count_map_entries_by_fd(replies).unwrap(), 1);
        // This NOEXIST collision must keep the previous reply timer.
        assert_eq!(run(&loaded, name, &a), 7);
        assert_eq!(wakeup(), BpfUdpConnState::WAKEUP_OPEN);
        assert_eq!(
            read_aya_udp_state_metrics(&loaded)
                .unwrap()
                .state_created_total,
            2
        );
        assert_eq!(
            read_aya_tproxy_metrics(&loaded)
                .unwrap()
                .redirect_track_update_failure_total,
            0
        );
    }
}

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn recent_udp_forward_preserves_changed_link_metadata() {
    use dae_ebpf_abi::BpfUdpRedirect;
    let loaded = udp_proxy();
    let (mut data, reply, tuple) = super::udp_direction_tests::flow(false);
    let key = crate::BpfRedirectKey {
        sip: tuple.sip,
        dip: tuple.dip,
        sport: tuple.sport,
        dport: tuple.dport,
        l4proto: 17,
        abi_version: crate::REDIRECT_TRACK_ABI_VERSION,
        padding: [0; 2],
        generation: (99u64 << 32) | 1,
    };
    let fd = map_fd(&loaded, "redirect_udp");
    let forward = "tproxy_lan_ingress_l2";
    let read = || {
        let mut v = [0; size_of::<BpfUdpRedirect>()];
        crate::lookup_map_elem_bytes(fd, bytes(&key), &mut v).unwrap();
        // All fields are plain ABI integers. The kernel clears lock and timer bytes.
        unsafe { v.as_ptr().cast::<BpfUdpRedirect>().read_unaligned() }
    };
    for mac in [9, 9, 8, 9] {
        data[6..12].fill(mac);
        assert_eq!(run(&loaded, forward, &data), 7);
        let value = read();
        assert_eq!(value.entry.smac, [mac; 6]);
        assert_ne!(value.last_seen_ns, 0);
        assert_eq!(run(&loaded, "tproxy_dae0_ingress", &reply), 7);
    }
}

#[test]
#[ignore = "requires kernel BPF access, IPv4/IPv6 loopback and DAE_TEST_NATIVE_BPF_OBJECT"]
fn tcp_socket_survives_loss_of_both_handoffs() {
    use super::listener_lifecycle_tests::loaded_with_netns;
    use crate::runtime_maps::{delete_map_elem_bytes, lookup_map_elem_bytes};
    use dae_ebpf_abi::{BpfTcpOwner, BpfTcpRedirect};
    use std::mem::{offset_of, size_of};
    use std::net::{TcpListener, TcpStream};
    use std::os::fd::AsRawFd;
    // The test sender, peer and listener all live in the caller's netns.
    let mut loaded =
        loaded_with_netns(None, Some(crate::RuntimeMapProfile::LowMemory), 1, u32::MAX);
    let wan = "tproxy_wan_egress_l2";
    let lan = "tproxy_lan_ingress_l2";
    let peer = "tproxy_dae0peer_ingress";
    let rx = "tproxy_dae0_ingress";
    for name in [wan, lan, peer, rx] {
        load(&mut loaded, name);
    }
    let owner = map_fd(&loaded, "tcp_owner");
    let redirects = map_fd(&loaded, "redirect_track");
    let routes = map_fd(&loaded, "routing_tuples_map");
    let rule = BpfMatchSet {
        kind: crate::MATCH_TYPE_FALLBACK,
        outbound: 2,
        mark: 0x1234_5678,
        ..Default::default()
    };
    update_map_elem_bytes(
        map_fd(&loaded, "routing_map"),
        &0u32.to_ne_bytes(),
        bytes(&rule),
    )
    .unwrap();
    for ipv6 in [false, true] {
        for from_wan in [false, true] {
            let listener = TcpListener::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (accepted, _) = listener.accept().unwrap();
            let (mut tx, mut reply) = packet(ipv6, 6);
            let (_, _, mut tuple) = super::udp_direction_tests::flow(ipv6);
            tuple.l4proto = 6;
            tuple.sport = client.local_addr().unwrap().port().to_be();
            tuple.dport = listener.local_addr().unwrap().port().to_be();
            if ipv6 {
                tuple.sip.u6_addr8 = std::net::Ipv6Addr::LOCALHOST.octets();
            }
            tuple.dip = tuple.sip;
            let pos = if ipv6 { 54 } else { 34 };
            let width = if ipv6 { 16 } else { 4 };
            for (data, a, b) in [
                (&mut tx, tuple.sport, tuple.dport),
                (&mut reply, tuple.dport, tuple.sport),
            ] {
                data[pos - width * 2..pos - width]
                    .copy_from_slice(&tuple.sip.u6_addr8[16 - width..]);
                data[pos - width..pos].copy_from_slice(&tuple.sip.u6_addr8[16 - width..]);
                data[pos..pos + 2].copy_from_slice(&a.to_ne_bytes());
                data[pos + 2..pos + 4].copy_from_slice(&b.to_ne_bytes());
            }
            let key = crate::BpfRedirectKey {
                sip: tuple.sip,
                dip: tuple.dip,
                sport: tuple.sport,
                dport: tuple.dport,
                l4proto: 6,
                abi_version: crate::REDIRECT_TRACK_ABI_VERSION,
                padding: [0; 2],
                generation: (99u64 << 32) | 1,
            };
            let forward = if from_wan { wan } else { lan };
            assert_eq!(run(&loaded, forward, &tx), 7);
            let mut snapshot = [0; size_of::<BpfTcpOwner>()];
            let read =
                |fd: i32, buf: &mut [u8]| lookup_map_elem_bytes(owner, &fd.to_ne_bytes(), buf);
            assert!(read(accepted.as_raw_fd(), &mut snapshot).is_err());
            tx[pos + 13] = 0x10;
            reply[pos + 13] = 0x10;
            if from_wan {
                assert_eq!(run(&loaded, peer, &tx), 0);
            } else {
                assert_eq!(run(&loaded, rx, &reply), 7);
            }
            read(accepted.as_raw_fd(), &mut snapshot).unwrap();
            assert_eq!(
                snapshot[offset_of!(BpfTcpRedirect, outbound)],
                if from_wan { 2 } else { 0 }
            );
            assert!(read(listener.as_raw_fd(), &mut snapshot).is_err());
            assert!(read(client.as_raw_fd(), &mut snapshot).is_err());
            if from_wan && !ipv6 {
                // Leave the live socket completely idle while both LRUs turn over.
                let mut churn = tx.clone();
                churn[pos + 13] = 2;
                for seq in 0..49_152u16 {
                    churn[28..30].copy_from_slice(&(seq + 256).to_be_bytes());
                    assert_eq!(run(&loaded, wan, &churn), 7);
                    assert_eq!(run(&loaded, peer, &churn), 2);
                }
            }
            // LRU order depends on the kernel and CPU. Record natural eviction,
            // then force any remaining entry out to test the same loss on all hosts.
            let evict = |fd, k: &[u8]| match delete_map_elem_bytes(fd, k) {
                Ok(()) => false,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(e) => panic!("failed to remove TCP handoff {e}"),
            };
            let evicted = (evict(redirects, bytes(&key)), evict(routes, bytes(&tuple)));
            if from_wan && !ipv6 {
                eprintln!("49152 TCP flows, evicted by LRU (redirect, route) = {evicted:?}");
            } else {
                assert_eq!(evicted, (false, false));
            }
            assert_eq!(run(&loaded, rx, &reply), 7);
            assert_eq!(run(&loaded, peer, &tx), 0);
            // A new SYN must never be admitted by a previous socket's backup.
            tx[pos + 13] = 2;
            assert_eq!(run(&loaded, peer, &tx), 2);
            tx[pos + 13] = 0x10;
            tx[6..12].fill(0x42);
            assert_eq!(run(&loaded, forward, &tx), 7);
            assert_eq!(run(&loaded, peer, &tx), 0);
            read(accepted.as_raw_fd(), &mut snapshot).unwrap();
            assert_eq!(&snapshot[4..10], &[0x42; 6]);
            if from_wan {
                let off = offset_of!(BpfTcpRedirect, mark);
                assert_eq!(&snapshot[off..off + 4], &rule.mark.to_ne_bytes());
            }
            eprintln!("ipv6={ipv6} wan={from_wan} both handoffs restored");
        }
    }
}
