#[test]
fn meek_transport_source_keeps_tls_construction_inside_the_owner() {
    let owner = include_str!("../meek_transport_owner.rs");
    let polling = include_str!("../../../dae-resident-tcp/src/vless_handlers/meek.rs");
    let runtime_owner = include_str!("../../../dae-resident-dataplane/src/runtime_owner.rs");
    let subscription = include_str!("../../../dae-resident-dataplane/src/subscription_fetch.rs");
    let control_owners =
        include_str!("../../../dae-resident-dataplane/src/control_transport_owners.rs");
    let requirements = include_str!(
        "../../../dae-resident-dataplane/src/control_transport_owners/requirements.rs"
    );
    let model = include_str!("../../../dae-resident-model/src/model.rs");
    let production = owner
        .split_once("#[cfg(test)]\nmod tests")
        .map_or(owner, |(production, _)| production);
    assert!(production.contains("open_async_resident_tls_client_with_binding"));
    assert!(!polling.contains("open_async_resident_tls_client"));
    assert!(polling.contains("acquire_meek_transport"));
    assert!(runtime_owner.contains("start_meek_transport_generation_owner"));
    assert!(requirements.contains("requires_meek_transport_owner"));
    assert!(subscription.contains("ControlTransportOwners"));
    assert!(control_owners.contains("start_meek_transport_generation_owner_on"));
    assert!(model.contains("requires_meek_transport_owner"));
}
