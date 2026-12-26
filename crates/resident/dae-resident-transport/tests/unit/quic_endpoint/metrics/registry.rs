use super::*;
use crate::quic_endpoint::{charge::QuicEndpointCharge, model::QuicEndpointOpenContext};

#[test]
fn poisoned_observability_registry_preserves_live_records_and_allows_release() {
    let registry = Mutex::new(QuicEndpointMetricsRegistry::default());
    let id = lock_registry(&registry).register(provenance(
        QuicEndpointProtocol::DnsOverHttp3,
        QuicEndpointCallerClass::ManualProbe,
        Some(OwnerGeneration::new(15)),
        false,
    ));
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = registry.lock().unwrap();
        panic!("injected metrics registry poison");
    }));
    assert!(lock_registry(&registry).live_record(id).is_some());
    lock_registry(&registry).release(id);
    assert!(lock_registry(&registry).live_record(id).is_none());
    assert!(registry.is_poisoned());
}

fn provenance(
    protocol: QuicEndpointProtocol,
    caller: QuicEndpointCallerClass,
    generation: Option<OwnerGeneration>,
    ipv6: bool,
) -> QuicEndpointProvenance {
    let endpoint_config = quinn_boring::helpers::default_endpoint_config();
    let charge =
        QuicEndpointCharge::for_socket(&endpoint_config, 1, protocol.uses_http3()).unwrap();
    let (remote, bind) = if ipv6 {
        ("[::1]:443".parse().unwrap(), "[::]:0".parse().unwrap())
    } else {
        (
            "127.0.0.1:443".parse().unwrap(),
            "0.0.0.0:0".parse().unwrap(),
        )
    };
    QuicEndpointOpenContext::isolated_test(protocol, caller, generation, b"metrics-registry-test")
        .finalize(
            remote,
            bind,
            0,
            QuicEndpointUnderlay::Ordinary,
            charge,
            charge,
        )
}

#[test]
fn creations_and_live_records_remain_sorted_by_typed_keys() {
    let generation = Some(OwnerGeneration::new(71));
    let mut registry = QuicEndpointMetricsRegistry {
        next_id: 9,
        ..Default::default()
    };
    let high_id = registry.register(provenance(
        QuicEndpointProtocol::DnsOverHttp3,
        QuicEndpointCallerClass::ManualProbe,
        generation,
        true,
    ));
    registry.next_id = 1;
    let low_id = registry.register(provenance(
        QuicEndpointProtocol::Hysteria2,
        QuicEndpointCallerClass::TcpData,
        generation,
        false,
    ));
    registry.endpoint_created(high_id);
    registry.endpoint_created(low_id);
    registry.endpoint_created(low_id);

    assert_eq!(
        registry
            .live
            .iter()
            .map(|entry| entry.id)
            .collect::<Vec<_>>(),
        vec![low_id, high_id]
    );
    let creations = &registry.generation_metrics(generation).unwrap().creations;
    assert!(creations.windows(2).all(|pair| pair[0].0 < pair[1].0));
    assert_eq!(creations.iter().map(|(_, count)| *count).sum::<u64>(), 3);

    let snapshot = registry.snapshot(generation);
    assert_eq!(snapshot["schema"], QUIC_ENDPOINT_METRICS_SCHEMA);
    assert_eq!(
        snapshot["schemaVersion"],
        QUIC_ENDPOINT_METRICS_SCHEMA_VERSION
    );
    assert_eq!(snapshot["cumulativeCreations"], 3);
    assert_eq!(
        snapshot["creationsByDimensions"][0]["protocol"],
        "hysteria2"
    );
    assert_eq!(snapshot["creationsByDimensions"][0]["count"], 2);
    assert_eq!(snapshot["creationsByDimensions"][1]["protocol"], "doh3");
    assert_eq!(snapshot["creationsByDimensions"][1]["count"], 1);
}

#[test]
fn live_generations_are_retained_and_inactive_history_keeps_highest_ids() {
    let current_generation = OwnerGeneration::new(130);
    let mut registry = QuicEndpointMetricsRegistry::default();
    let unassigned = registry.register(provenance(
        QuicEndpointProtocol::Juicity,
        QuicEndpointCallerClass::ManagedDns,
        None,
        false,
    ));
    let current = registry.register(provenance(
        QuicEndpointProtocol::Tuic,
        QuicEndpointCallerClass::TcpData,
        Some(current_generation),
        false,
    ));
    let other_live_high = registry.register(provenance(
        QuicEndpointProtocol::DnsOverQuic,
        QuicEndpointCallerClass::ConfiguredDns,
        Some(OwnerGeneration::new(120)),
        false,
    ));
    let other_live_low = registry.register(provenance(
        QuicEndpointProtocol::Hysteria2,
        QuicEndpointCallerClass::BackgroundHealth,
        Some(OwnerGeneration::new(110)),
        false,
    ));

    for generation in [140, 150, 160] {
        let id = registry.register(provenance(
            QuicEndpointProtocol::XhttpHttp3,
            QuicEndpointCallerClass::ManualProbe,
            Some(OwnerGeneration::new(generation)),
            true,
        ));
        registry.release(id);
    }

    let snapshot = registry.runtime_snapshot(current_generation);
    assert_eq!(snapshot["unassigned"]["liveStates"]["total"], 1);
    assert_eq!(
        snapshot["otherLiveGenerations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value["generation"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![110, 120]
    );
    assert_eq!(
        snapshot["inactiveGenerationHistory"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value["generation"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        vec![150, 160]
    );

    for id in [unassigned, current, other_live_high, other_live_low] {
        registry.release(id);
    }
}

#[test]
fn release_records_closed_before_removing_the_live_record() {
    let generation = Some(OwnerGeneration::new(170));
    let mut registry = QuicEndpointMetricsRegistry::default();
    let id = registry.register(provenance(
        QuicEndpointProtocol::Tuic,
        QuicEndpointCallerClass::UdpData,
        generation,
        false,
    ));
    registry.endpoint_created(id);
    registry.transition(id, PhysicalOwnerState::Ready);
    registry.transition(id, PhysicalOwnerState::Failed);
    registry.transition(id, PhysicalOwnerState::Ready);
    registry.transition(id, PhysicalOwnerState::Draining);
    registry.release(id);

    assert!(registry.live_record(id).is_none());
    let snapshot = registry.snapshot(generation);
    assert_eq!(snapshot["cumulativeCreations"], 1);
    assert_eq!(snapshot["stateTransitions"]["failed"], 1);
    assert_eq!(snapshot["stateTransitions"]["draining"], 1);
    assert_eq!(snapshot["stateTransitions"]["closed"], 1);
    assert_eq!(snapshot["liveStates"]["total"], 0);
}

#[test]
fn wrapped_ids_skip_existing_live_records() {
    let mut registry = QuicEndpointMetricsRegistry {
        next_id: u64::MAX,
        ..Default::default()
    };
    let first = registry.register(provenance(
        QuicEndpointProtocol::Tuic,
        QuicEndpointCallerClass::TcpData,
        Some(OwnerGeneration::new(180)),
        false,
    ));
    registry.next_id = u64::MAX;
    let second = registry.register(provenance(
        QuicEndpointProtocol::Tuic,
        QuicEndpointCallerClass::UdpData,
        Some(OwnerGeneration::new(180)),
        false,
    ));

    assert_eq!((first, second), (1, 2));
    assert_eq!(registry.live.len(), 2);
    assert_eq!(registry.live[0].id, 1);
    assert_eq!(registry.live[1].id, 2);
}
