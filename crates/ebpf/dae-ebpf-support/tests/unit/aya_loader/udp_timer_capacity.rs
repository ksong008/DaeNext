//! Distinguish deliberate full-table rejection from timer initialization races.
use super::listener_lifecycle_tests::{bytes, load, loaded_with_profile, map_fd, packet};
use super::*;
use aya::programs::{TestRun, TestRunOptions};
use std::time::{Duration, Instant};

#[test]
#[ignore = "requires kernel BPF access and DAE_TEST_NATIVE_BPF_OBJECT"]
fn low_memory_udp_state_preserves_entries_until_ttl_and_recovers_full_capacity() {
    let idle_ns = std::env::var("DAE_TEST_UDP_IDLE_TIMEOUT_NS")
        .map_or(5_000_000_000, |value| value.parse::<u64>().unwrap());
    let mut loaded = loaded_with_profile(Some(idle_ns), Some(crate::RuntimeMapProfile::LowMemory));
    let name = "tproxy_lan_ingress_l2";
    load(&mut loaded, name);
    let direct = crate::BpfMatchSet {
        kind: crate::MATCH_TYPE_FALLBACK,
        outbound: 0,
        ..Default::default()
    };
    crate::runtime_maps::update_map_elem_bytes(
        map_fd(&loaded, "routing_map"),
        &0_u32.to_ne_bytes(),
        bytes(&direct),
    )
    .unwrap();
    let state_fd = map_fd(&loaded, "udp_conn_state_map");
    let capacity = loaded
        .report
        .loaded_map_specs
        .iter()
        .find(|map| map.name == "udp_conn_state_map")
        .unwrap()
        .max_entries;
    assert_eq!(capacity, 32768);
    let program: &SchedClassifier = loaded.ebpf.program(name).unwrap().try_into().unwrap();
    let mut context = [0_u32; 12];
    context[10] = 1;
    let pressure = || pressure_row(&loaded, 0);
    assert_eq!(pressure().capacity, capacity);
    let invoke = |index: u32, port: u16| {
        let mut data = packet(17);
        data[36..38].copy_from_slice(&port.to_be_bytes());
        data[34..36].copy_from_slice(&(1024 + index as u16).to_be_bytes());
        program
            .test_run(TestRunOptions {
                data_in: Some(&data),
                ctx_in: Some(bytes(&context)),
                ..Default::default()
            })
            .unwrap()
            .return_value
    };
    let started = Instant::now();
    let ordinary = capacity - (capacity >> 8);
    for index in 0..ordinary {
        assert_eq!(
            invoke(index, 443),
            u32::MAX,
            "unexpected reject before full table at {index}"
        );
    }
    assert_eq!(invoke(ordinary, 443), 2);
    assert_eq!(pressure().reserved_rejects, 1);
    for index in ordinary..capacity {
        assert_eq!(invoke(index, 53), 7, "DNS reserve at {index}");
    }
    assert_eq!(pressure().occupied(), capacity);
    assert_eq!(invoke(capacity, 53), 2);
    assert_eq!(pressure().full, 1);
    assert_eq!(pressure().pending, 0);
    assert_eq!(pressure().peak, u64::from(capacity));
    assert!(
        started.elapsed() < Duration::from_nanos(idle_ns),
        "fixture fill exceeded TTL"
    );
    assert_eq!(
        crate::count_map_entries_by_fd(state_fd).unwrap(),
        u64::from(capacity)
    );
    for index in capacity..capacity + 32 {
        assert_eq!(invoke(index, 443), 2, "full table must fail closed");
    }
    for index in 0..64 {
        assert_eq!(
            invoke(index, 443),
            u32::MAX,
            "full table rejected an existing flow"
        );
    }
    let metrics = read_aya_udp_state_metrics(&loaded).unwrap();
    assert_eq!(metrics.state_created_total, u64::from(capacity));
    assert_eq!(metrics.insert_failure_total, 34);
    assert_eq!(
        metrics.timer_init_failure_total
            + metrics.timer_callback_failure_total
            + metrics.timer_start_failure_total,
        0
    );
    let deadline = Instant::now() + Duration::from_nanos(idle_ns) + Duration::from_secs(5);
    while crate::count_map_entries_by_fd(state_fd).unwrap() != 0 {
        assert!(
            Instant::now() < deadline,
            "full UDP state table did not reclaim all timers"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let counts = pressure();
    eprintln!("post expiry {counts:?}");
    assert_eq!(counts.occupied(), 0);
    assert_eq!(counts.charged, 0);
    assert_eq!(counts.pending, 0);
    assert_eq!(counts.peak, u64::from(capacity));
    assert_eq!(counts.expired, u64::from(capacity));
    assert_eq!(counts.abandoned, 0);
    assert_eq!(counts.reserved_rejects, 33);
    assert_eq!(
        invoke(capacity, 443),
        u32::MAX,
        "expired capacity was not reusable"
    );
    eprintln!(
        "LowMemory: {capacity} admitted, 34 deliberate rejects including reserve, 64 existing refreshes, all expired, new flow admitted; TTL={idle_ns}ns"
    );
}

pub(super) fn pressure_row(
    loaded: &AyaUserspaceLoadedObject,
    row: u32,
) -> dae_ebpf_abi::BpfUdpPressure {
    let mut value = [0u8; size_of::<dae_ebpf_abi::BpfUdpPressure>()];
    crate::runtime_maps::lookup_map_elem_bytes(
        map_fd(loaded, "udp_pressure"),
        &row.to_ne_bytes(),
        &mut value,
    )
    .unwrap();
    // SAFETY: fixed-size repr(C) of integer counters.
    unsafe {
        value
            .as_ptr()
            .cast::<dae_ebpf_abi::BpfUdpPressure>()
            .read_unaligned()
    }
}
