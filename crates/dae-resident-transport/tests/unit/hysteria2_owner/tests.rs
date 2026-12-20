use super::*;

#[test]
fn owner_key_is_generation_and_normalized_identity_scoped() {
    let first = Hysteria2OwnerKey::fixture(7, b"node-a");
    let same = Hysteria2OwnerKey::fixture(7, b"node-a");
    let next_generation = Hysteria2OwnerKey::fixture(8, b"node-a");
    let other_node = Hysteria2OwnerKey::fixture(7, b"node-b");
    assert_eq!(first, same);
    assert_ne!(first, next_generation);
    assert_ne!(first, other_node);
    assert!(!format!("{first:?}").contains("node-a"));
}

#[test]
fn logical_lease_admission_reconciles_after_drop() {
    let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
    let admission = Hysteria2LogicalLeaseAdmission::new(Some(2), Arc::clone(&metrics));
    let first = admission.reserve().unwrap();
    let second = admission.reserve().unwrap();
    let Err(error) = admission.reserve() else {
        panic!("the third logical lease must exceed the configured budget");
    };
    assert!(error.contains("budget is full"));
    assert_eq!(admission.active.load(Ordering::Relaxed), 2);
    assert_eq!(admission.high_water.load(Ordering::Relaxed), 2);
    drop(first);
    assert_eq!(admission.active.load(Ordering::Relaxed), 1);
    drop(second);
    assert_eq!(admission.active.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.active_leases.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.logical_lease_rejections.load(Ordering::Relaxed), 1);
}

#[test]
fn automatic_logical_lease_admission_exceeds_old_profile_watermarks_and_reconciles() {
    let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
    let admission = Hysteria2LogicalLeaseAdmission::new(None, Arc::clone(&metrics));
    let reservations = (0..8_192)
        .map(|_| admission.reserve().unwrap())
        .collect::<Vec<_>>();

    assert_eq!(admission.active.load(Ordering::Relaxed), 8_192);
    assert_eq!(admission.high_water.load(Ordering::Relaxed), 8_192);
    assert_eq!(metrics.logical_lease_rejections.load(Ordering::Relaxed), 0);
    drop(reservations);
    assert_eq!(admission.active.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.active_leases.load(Ordering::Relaxed), 0);
}

#[test]
fn empty_registry_runtime_is_owned_and_joinable() {
    let stop = ResidentStopSignal::shared();
    let (handle, thread) = start_hysteria2_owner_registry(
        9_901,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();
    let snapshot = handle.metrics_snapshot();
    assert_eq!(snapshot["generation"], 9_901);
    assert_eq!(snapshot["activeOwners"], 0);
    stop.store(true, Ordering::Relaxed);
    thread.join().unwrap();
    let snapshot = handle.metrics_snapshot();
    assert_eq!(snapshot["draining"], true);
    assert_eq!(snapshot["activeOwners"], 0);
    assert_eq!(snapshot["activeLogicalLeases"], 0);
}

#[test]
fn daemon_hysteria2_consumers_receive_the_generation_owner_handle() {
    let consumers = [
        include_str!("../../../../dae-resident-dataplane/src/runtime/generation_builder.rs"),
        include_str!("../../../../dae-resident-tcp/src/proxy_fetch.rs"),
        include_str!("../../../../dae-resident-udp/src/udp/session_actor.rs"),
        include_str!("../../../../dae-resident-dataplane/src/udp/proxy_dns_forwarder.rs"),
        include_str!("../../../../dae-resident-dataplane/src/runtime/health_scheduler.rs"),
        include_str!("../../../../dae-resident-dataplane/src/probe/native_tcp/quic_stream.rs"),
    ];
    for source in consumers {
        assert!(
            source.contains("hysteria2_owner_registry"),
            "every production Hysteria2 consumer must receive an explicit owner registry"
        );
    }
    let subscription = include_str!("../../../../dae-resident-dataplane/src/subscription_fetch.rs");
    let control_owners =
        include_str!("../../../../dae-resident-dataplane/src/control_transport_owners.rs");
    let requirements = include_str!(
        "../../../../dae-resident-dataplane/src/control_transport_owners/requirements.rs"
    );
    assert!(subscription.contains("ControlTransportOwners"));
    assert!(subscription.contains("registries.hysteria2()"));
    assert!(control_owners.contains("start_hysteria2_owner_registry_on"));
    assert!(requirements.contains("Hysteria2QuicTcp"));
    assert!(
        include_str!("../../../../dae-resident-udp/src/udp/session_executor/quic.rs")
            .contains("Hysteria2UdpSessionLease")
    );
    assert!(
        include_str!("../../../../dae-resident-tcp/src/proxy_dispatch/quic_handlers.rs")
            .contains("Hysteria2OwnerRegistryHandle")
    );
}

impl Hysteria2OwnerKey {
    pub(super) fn fixture(generation: u64, identity: &[u8]) -> Self {
        let mut digest = Sha256::new();
        digest.update(HYSTERIA2_OWNER_IDENTITY_DOMAIN);
        update_identity_part(&mut digest, identity);
        Self {
            generation: OwnerGeneration::new(generation),
            digest: digest.finalize().into(),
            datagram_only: false,
        }
    }
}
