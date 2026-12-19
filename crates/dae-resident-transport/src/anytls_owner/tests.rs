use super::*;

fn resources() -> AnyTlsOwnerResourceProfile {
    AnyTlsOwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory)
}

#[test]
fn sid_allocator_is_nonzero_wrap_aware_and_quarantines_retired_ids() {
    let resources = resources();
    let mut allocator = AnyTlsSidAllocator::new();
    assert_eq!(allocator.allocate(resources).unwrap(), 1);
    allocator.retire(1, resources);
    allocator.next = 0;
    assert_eq!(allocator.allocate(resources).unwrap(), 2);

    allocator.next = u32::MAX - 1;
    assert_eq!(allocator.allocate(resources).unwrap(), u32::MAX);
    allocator.retire(u32::MAX, resources);
    assert_eq!(allocator.allocate(resources).unwrap(), 2);
    assert!(allocator.is_quarantined(1, resources));
    assert!(allocator.is_quarantined(u32::MAX, resources));
}

#[test]
fn production_anytls_callers_cannot_reopen_physical_tls_directly() {
    let owner = include_str!("../anytls_owner.rs");
    let tcp = include_str!("../../../dae-resident-tcp/src/proxy_dispatch/anytls.rs");
    let udp = include_str!("../../../dae-resident-udp/src/udp/session_executor/anytls.rs");
    let native_probe =
        include_str!("../../../dae-resident-dataplane/src/probe/native_tcp/frame_tls.rs");
    let manual_runtime = include_str!("../../../dae-resident-dataplane/src/runtime_owner.rs");
    let health_checks =
        include_str!("../../../dae-resident-dataplane/src/runtime/health_checks.rs");
    let constructor = "open_async_resident_tls_client_with_binding";
    let owner_production = owner
        .split_once("#[cfg(test)]\nmod tests")
        .map_or(owner, |(production, _)| production);
    for child in [
        include_str!("identity.rs"),
        include_str!("stream.rs"),
        include_str!("padding.rs"),
    ] {
        assert!(!child.contains(constructor));
    }
    assert!(owner_production.contains(constructor));
    assert!(owner_production.contains("anytls_link::handshake_auth_bytes"));
    assert!(!tcp.contains(constructor));
    assert!(!udp.contains(constructor));
    assert!(!native_probe.contains(constructor));
    assert!(!tcp.contains("let sid = 1_u32"));
    assert!(!udp.contains("sid == 1"));
    assert!(manual_runtime.contains("owners.anytls()"));
    assert!(health_checks.contains(".with_anytls(anytls_owner_registry)"));
}
