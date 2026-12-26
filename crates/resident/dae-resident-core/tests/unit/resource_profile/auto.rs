use super::*;
use std::path::PathBuf;

#[test]
fn automatic_profile_uses_stable_memory_boundaries() {
    assert_eq!(
        profile_for_memory_capacity(AUTO_LOW_MEMORY_MAX_BYTES),
        ResidentRuntimeProfile::LowMemory
    );
    assert_eq!(
        profile_for_memory_capacity(AUTO_LOW_MEMORY_MAX_BYTES + 1),
        ResidentRuntimeProfile::Balanced
    );
    assert_eq!(
        profile_for_memory_capacity(AUTO_HIGH_PERFORMANCE_LOWER_BOUND_BYTES - 1),
        ResidentRuntimeProfile::Balanced
    );
    assert_eq!(
        profile_for_memory_capacity(AUTO_HIGH_PERFORMANCE_LOWER_BOUND_BYTES),
        ResidentRuntimeProfile::HighPerformance
    );
}

#[test]
fn automatic_profile_uses_the_smallest_effective_capacity() {
    let limited = automatic_profile_decision_for_capacities(
        Some(16 * GIBIBYTE),
        Some((512 * MEBIBYTE, "cgroup-v2-memory.max")),
    );
    assert_eq!(limited.profile, ResidentRuntimeProfile::LowMemory);
    assert_eq!(limited.effective_memory_bytes, Some(512 * MEBIBYTE));
    assert_eq!(limited.capacity_source, Some("cgroup-v2-memory.max"));

    let host_limited = automatic_profile_decision_for_capacities(
        Some(512 * MEBIBYTE),
        Some((16 * GIBIBYTE, "cgroup-v2-memory.max")),
    );
    assert_eq!(host_limited.profile, ResidentRuntimeProfile::LowMemory);
    assert_eq!(
        host_limited.capacity_source,
        Some(HOST_MEMORY_CAPACITY_SOURCE)
    );

    let unavailable = automatic_profile_decision_for_capacities(None, None);
    assert_eq!(unavailable.profile, ResidentRuntimeProfile::Balanced);
    assert_eq!(unavailable.source, "auto-fallback");
}

#[test]
fn parses_host_memtotal_without_using_available_memory() {
    let meminfo = "MemTotal:         494436 kB\nMemAvailable:     400000 kB\n";
    assert_eq!(parse_memtotal_bytes(meminfo), Some(494436 * 1024));
    assert_eq!(parse_memtotal_bytes("MemAvailable: 10 kB\n"), None);
}

#[test]
fn small_host_only_headroom_uses_proportional_tcp_thresholds() {
    use TcpAdmissionMemoryPressure::{Clear, Hold, Pause};

    let host_only = resolve_process_memory_cgroup("", "").unwrap();
    assert_eq!(host_only, MemoryCgroupAvailability::HostOnly);
    let unmounted = resolve_process_memory_cgroup("0::/\n", "").unwrap();
    assert_eq!(unmounted, MemoryCgroupAvailability::UnavailableAtRoot);
    assert!(resolve_process_memory_cgroup("0::/limited\n", "").is_err());
    for (available, pressure) in [(6553, Pause), (6554, Hold), (8192, Clear)] {
        let meminfo = format!("MemTotal: 32768 kB\nMemAvailable: {available} kB\n");
        let sample = parse_host_memory_headroom(&meminfo).unwrap();
        assert_eq!(sample.tcp_pressure, pressure);
        assert_eq!(sample.udp_available_bytes, Some((available - 4096) * 1024));
        let sample = sample.with_cgroup(Ok(MemoryCgroupAvailability::UnavailableAtRoot));
        assert_eq!(sample.tcp_pressure, pressure);
        assert!(sample.tcp_complete);
        assert_eq!(sample.udp_available_bytes, None);
    }
    assert!(parse_host_memory_headroom("MemTotal: 32768 kB\n").is_err());
    assert_eq!(
        TcpAdmissionMemoryPressure::from_available(GIBIBYTE, 32 * GIBIBYTE),
        Pause
    );
    assert_eq!(
        TcpAdmissionMemoryPressure::from_available(5 * GIBIBYTE / 4, 32 * GIBIBYTE),
        Clear
    );
}

#[test]
fn udp_host_reserve_scales_with_memory_and_saturates_at_one_gibibyte() {
    for (total, available, headroom) in [
        (107_940, 42_416, 42_416 - 107_940 / 8),
        (107_940, 13_000, 0),
        (524_288, 131_072, 65_536),
        (16 * 1024 * 1024, 2 * 1024 * 1024, 1024 * 1024),
    ] {
        let meminfo = format!("MemTotal: {total} kB\nMemAvailable: {available} kB\n");
        let sample = parse_host_memory_headroom(&meminfo).unwrap();
        // The byte-level reservation may include a fraction of a KiB.
        assert_eq!(sample.udp_available_bytes.unwrap().div_ceil(1024), headroom);
    }
}

#[test]
fn resolves_v2_and_v1_memory_limit_paths() {
    let v2_cgroup = "0::/system.slice/daed.service\n";
    let v2_mount = "36 25 0:31 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n";
    assert_eq!(
        resolve_memory_limit_path(v2_cgroup, v2_mount),
        Some(ProcessMemoryCgroup {
            path: PathBuf::from("/sys/fs/cgroup/system.slice/daed.service"),
            mount: PathBuf::from("/sys/fs/cgroup"),
            source: "cgroup-v2-memory.max",
            limit_file: "memory.max",
        })
    );

    let v1_cgroup = "5:cpu:/slice\n7:memory:/limited/daed\n0::/ignored\n";
    let v1_mount = format!(
        "{v2_mount}41 25 0:37 /limited /sys/fs/cgroup/memory rw - cgroup cgroup rw,memory\n"
    );
    assert_eq!(
        resolve_memory_limit_path(v1_cgroup, &v1_mount),
        Some(ProcessMemoryCgroup {
            path: PathBuf::from("/sys/fs/cgroup/memory/daed"),
            mount: PathBuf::from("/sys/fs/cgroup/memory"),
            source: "cgroup-v1-memory.limit_in_bytes",
            limit_file: "memory.limit_in_bytes",
        })
    );
}

#[test]
fn cgroup_mount_resolution_prefers_visible_ancestors() {
    let bind = "40 25 0:31 /slice/owner /owner rw - cgroup2 cgroup rw\n";
    let full = "36 25 0:31 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n";
    let group = resolve_memory_limit_path("0::/slice/owner\n", &format!("{bind}{full}")).unwrap();
    assert_eq!(group.path, PathBuf::from("/sys/fs/cgroup/slice/owner"));
    assert_eq!(group.mount, PathBuf::from("/sys/fs/cgroup"));
    assert!(resolve_process_memory_cgroup("0::/unrelated\n", bind).is_err());
    assert!(resolve_process_memory_cgroup("0::/../slice\n", full).is_err());
    assert_eq!(
        resolve_memory_limit_path("0::/\n", bind).unwrap().path,
        PathBuf::from("/owner")
    );
}

#[test]
fn parses_cgroup_limits_and_unlimited_values() {
    assert_eq!(parse_memory_limit("max", "memory.max").unwrap(), None);
    assert_eq!(
        parse_memory_limit("536870912", "memory.max").unwrap(),
        Some(536870912)
    );
    assert_eq!(
        parse_memory_limit(
            &CGROUP_V1_UNLIMITED_THRESHOLD.to_string(),
            "memory.limit_in_bytes"
        )
        .unwrap(),
        None
    );
}

#[test]
fn memory_headroom_uses_ancestor_limit_and_usage() {
    use TcpAdmissionMemoryPressure::{Clear, Hold, Pause};

    let root =
        std::env::temp_dir().join(format!("resident-memory-headroom-{}", std::process::id()));
    let child = root.join("child");
    std::fs::create_dir_all(&child).unwrap();
    for (path, max, high, used) in [(&root, "1000", "max", "800"), (&child, "max", "max", "400")] {
        std::fs::write(path.join("memory.max"), max).unwrap();
        std::fs::write(path.join("memory.high"), high).unwrap();
        std::fs::write(path.join("memory.current"), used).unwrap();
    }
    let mut group = ProcessMemoryCgroup {
        path: child.clone(),
        mount: root.clone(),
        source: "test",
        limit_file: "memory.max",
    };
    let sample = |group: &ProcessMemoryCgroup| {
        let mut sample = ResidentMemoryHeadroom {
            udp_available_bytes: Some(5000),
            udp_cgroup_pressure: Some(false),
            tcp_pressure: Clear,
            tcp_complete: true,
            ..Default::default()
        };
        group.sample_headroom(&mut sample);
        assert_eq!(sample.tcp_complete, sample.udp_available_bytes.is_some());
        (
            sample.udp_available_bytes,
            sample.udp_cgroup_pressure,
            sample.tcp_pressure,
        )
    };
    assert_eq!(sample(&group), (Some(75), Some(false), Pause));
    std::fs::write(root.join("memory.high"), "820").unwrap();
    assert_eq!(sample(&group), (Some(0), Some(true), Pause));
    let mut snapshot =
        parse_host_memory_headroom("MemTotal: 2000 kB\nMemAvailable: 1500 kB\n").unwrap();
    group.sample_headroom(&mut snapshot);
    assert_eq!(snapshot.hard_headroom(), Some(200));
    assert_eq!(snapshot.soft_available_bytes, Some(20));
    assert!(snapshot.suppress_quic_growth());
    assert!(ResidentMemoryHeadroom::default().suppress_quic_growth());
    std::fs::write(child.join("memory.max"), "500").unwrap();
    let mut tightened = ResidentMemoryHeadroom::default();
    group.sample_headroom(&mut tightened);
    assert_eq!(tightened.hard_headroom(), Some(100));
    assert_eq!(tightened.soft_available_bytes, Some(20));
    std::fs::write(child.join("memory.high"), "invalid").unwrap();
    let mut incomplete =
        parse_host_memory_headroom("MemTotal: 2000 kB\nMemAvailable: 1500 kB\n").unwrap();
    group.sample_headroom(&mut incomplete);
    assert!(!incomplete.tcp_complete);
    assert_eq!(incomplete.hard_headroom(), Some(100));
    assert!(incomplete.suppress_quic_growth());
    std::fs::write(child.join("memory.high"), "max").unwrap();
    std::fs::write(child.join("memory.max"), "max").unwrap();
    std::fs::write(root.join("memory.current"), "640").unwrap();
    assert_eq!(sample(&group), (Some(155), Some(false), Hold));
    std::fs::write(root.join("memory.current"), "600").unwrap();
    assert_eq!(sample(&group), (Some(195), Some(false), Clear));
    std::fs::write(child.join("memory.max"), "invalid").unwrap();
    assert_eq!(sample(&group), (None, None, Hold));
    std::fs::write(root.join("memory.current"), "800").unwrap();
    assert_eq!(sample(&group), (None, Some(true), Pause));

    group.limit_file = "memory.limit_in_bytes";
    std::fs::write(
        child.join(group.limit_file),
        CGROUP_V1_UNLIMITED_THRESHOLD.to_string(),
    )
    .unwrap();
    std::fs::write(root.join(group.limit_file), "1000").unwrap();
    std::fs::write(root.join("memory.usage_in_bytes"), "800").unwrap();
    assert_eq!(sample(&group), (Some(75), Some(false), Pause));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn startup_sizing_uses_only_visible_hard_limits() {
    let root = std::env::temp_dir().join(format!("resident-hard-limit-{}", std::process::id()));
    let parent = root.join("mount/parent");
    let child = parent.join("leaf");
    std::fs::create_dir_all(&child).unwrap();
    let mut group = ProcessMemoryCgroup {
        mount: root.join("mount"),
        path: child.clone(),
        source: "test",
        limit_file: "memory.max",
    };
    std::fs::write(root.join("memory.max"), "1").unwrap();
    std::fs::write(parent.join("memory.high"), "2").unwrap();
    std::fs::write(child.join("memory.max"), "max").unwrap();
    assert_eq!(group.hard_limit(), None);
    std::fs::write(parent.join("memory.max"), "512").unwrap();
    for value in ["max", "1024", "invalid"] {
        std::fs::write(child.join("memory.max"), value).unwrap();
        assert_eq!(group.hard_limit(), Some(512));
    }
    std::fs::write(child.join("memory.max"), "256").unwrap();
    assert_eq!(group.hard_limit(), Some(256));
    std::fs::write(group.mount.join("memory.max"), "128").unwrap();
    assert_eq!(group.hard_limit(), Some(128));
    group.limit_file = "memory.limit_in_bytes";
    std::fs::write(
        child.join(group.limit_file),
        CGROUP_V1_UNLIMITED_THRESHOLD.to_string(),
    )
    .unwrap();
    std::fs::write(parent.join(group.limit_file), "384").unwrap();
    assert_eq!(group.hard_limit(), Some(384));
    std::fs::remove_dir_all(root).unwrap();
}
