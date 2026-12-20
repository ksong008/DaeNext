use super::acquire::least_loaded_vless_mux_physical;
use super::*;

pub(super) fn selection_test_physical(
    instance_id: u64,
    active_logical: usize,
    accepting: bool,
    closed: bool,
) -> Arc<VlessMuxPhysicalHandle> {
    let (sender, _receiver) = mpsc::channel(1);
    Arc::new(VlessMuxPhysicalHandle {
        stop: dae_resident_core::ResidentStopSignal::shared(),
        instance_id,
        sender,
        logical_stream_limit: usize::MAX,
        active_logical: AtomicUsize::new(active_logical),
        cumulative_logical: AtomicUsize::new(active_logical),
        accepting: AtomicBool::new(accepting),
        closed: AtomicBool::new(closed),
        idle: AtomicBool::new(active_logical == 0),
        idle_since: Mutex::new(Instant::now()),
        abort: OnceLock::new(),
        metrics: Arc::new(VlessMuxOwnerMetrics::default()),
    })
}

#[test]
fn vless_mux_linear_selection_is_stable_and_skips_ineligible_physical() {
    let first = selection_test_physical(1, 2, true, false);
    let stable_tie = selection_test_physical(2, 1, true, false);
    let later_tie = selection_test_physical(3, 1, true, false);
    let closed = selection_test_physical(4, 0, true, true);
    let retired = selection_test_physical(5, 0, false, false);
    let saturated = selection_test_physical(6, 4, true, false);
    let physical = vec![
        Arc::clone(&first),
        Arc::clone(&stable_tie),
        later_tie,
        closed,
        retired,
        saturated,
    ];

    let selected = least_loaded_vless_mux_physical(&physical, 4).unwrap();
    assert_eq!(selected.instance_id, stable_tie.instance_id);
    assert_eq!(
        least_loaded_vless_mux_physical(&physical, 1).map(|selected| selected.instance_id),
        None
    );
}

#[test]
fn vless_mux_source_keeps_tls_construction_inside_owner() {
    let owner = include_str!("../../../src/vless_mux_owner.rs");
    let connection = include_str!("../../../../dae-resident-tcp/src/vless_handlers/connection.rs");
    let probe = include_str!("../../../../dae-resident-dataplane/src/probe/native_tcp/vless.rs");
    let runtime_owner = include_str!("../../../../dae-resident-dataplane/src/runtime_owner.rs");
    let subscription = include_str!("../../../../dae-resident-dataplane/src/subscription_fetch.rs");
    let control_owners =
        include_str!("../../../../dae-resident-dataplane/src/control_transport_owners.rs");
    let requirements = include_str!(
        "../../../../dae-resident-dataplane/src/control_transport_owners/requirements.rs"
    );
    let model = include_str!("../../../../dae-resident-model/src/model.rs");
    let build = include_str!("../../../src/vless_mux_owner/build.rs");
    let session = include_str!("../../../src/vless_mux_owner/session.rs");
    let constructor = "open_async_resident_tls_client_with_binding";
    assert!(build.contains("open_async_resident_tls_client_with_binding(&"));
    assert!(!owner.contains(constructor));
    assert!(!session.contains(constructor));
    assert!(connection.contains("acquire_vless_mux_logical_stream"));
    assert!(probe.contains("acquire_vless_mux_logical_stream"));
    assert!(runtime_owner.contains("start_vless_mux_generation_owner"));
    assert!(requirements.contains("requires_vless_mux_owner"));
    assert!(subscription.contains("ControlTransportOwners"));
    assert!(control_owners.contains("start_vless_mux_generation_owner_on"));
    assert!(model.contains("requires_vless_mux_owner"));
    assert!(!connection.contains("resident_mux_stream_id"));
    assert!(!connection.contains("relay_tcp_over_vless_mux_tls_async"));
    assert!(!probe.contains("target.port().to_be_bytes"));
    for source in [
        owner,
        build,
        session,
        include_str!("../../../src/vless_mux_owner/acquire.rs"),
        include_str!("../../../src/vless_mux_owner/registry.rs"),
    ] {
        assert!(!source.contains("physical.sort_by_key"));
    }
}
