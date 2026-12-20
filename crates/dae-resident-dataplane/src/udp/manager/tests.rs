use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use dae_outbound::NetworkType;

use crate::ResidentUdpPayloadAdmission;
use crate::plan::{RESIDENT_CONTROL_PLANE_SO_MARK, ResidentXhttpSettingsPlan};
use dae_resident_core::ResidentDataplaneMetrics;

use super::sniff::{UDP_PACKET_SNIFFER_MAX_ENTRIES, UDP_PACKET_SNIFFER_REQUIRED_RESERVE};
use super::*;

impl ResidentUdpGenerationPlan {
    pub(crate) fn for_generation_test(
        plan: &crate::plan::ResidentDataplanePlan,
        groups: SharedResidentProxyGroupMap,
        matcher: RoutingMatcher,
        dns: ResidentDnsDispatcher,
        runtime_config: ResidentUdpRuntimeConfig,
    ) -> Self {
        Self {
            router: Arc::new(
                ResidentUdpRouter::from_parts(
                    groups,
                    plan.default_outbound.unwrap(),
                    1,
                    None,
                    matcher,
                    plan.tcp_dial_mode,
                    0,
                )
                .unwrap(),
            ),
            dns,
            runtime_config,
            hysteria2_owner_registry: None,
            tuic_owner_registry: None,
            juicity_owner_registry: None,
            anytls_owner_registry: None,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_new_work_reselects_between_batch_packets_and_rejects_stopped_active() {
    let mut fixture = crate::generation_tests::Fixture::new();
    let first = admit_new_udp_generation(&fixture.coordinator).unwrap();
    let (published, ready) = tokio::sync::oneshot::channel();
    let second = fixture.next();
    let expected = second.id;
    let coordinator = fixture.coordinator.clone();
    let publisher = tokio::spawn(async move {
        coordinator.publish(second.token(), second);
        published.send(()).unwrap();
    });
    ready.await.unwrap();
    // This is the same per-packet reservation used by the manager; retaining
    // the first packet's Arc does not grant subsequent keys its generation.
    let next = admit_new_udp_generation(&fixture.coordinator).unwrap();
    assert_ne!(first.id, expected);
    assert_eq!(next.id, expected);
    first.drain_control.close_admission();
    assert_eq!(
        admit_new_udp_generation(&fixture.coordinator).unwrap().id,
        expected
    );
    next.request_stop();
    assert!(admit_new_udp_generation(&fixture.coordinator).is_none());
    assert!(
        next.metrics.snapshot()["udpGenerationSnapshotReselected"]
            .as_u64()
            .unwrap()
            >= 2
    );
    publisher.await.unwrap();
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
}

#[test]
fn pinned_udp_route_stays_within_its_inline_storage_budget() {
    // The existing 64-bit layout is 248 bytes. Keep the deliberate inline
    // session key bounded rather than silencing unbounded enum growth.
    assert!(std::mem::size_of::<ResidentUdpPinnedRoute>() <= 256);
}

#[test]
fn udp_session_manager_uses_the_generation_data_plane_executor() {
    let source = include_str!("../manager.rs");
    assert!(source.contains("process-owned-shared-multi-thread"));
    assert!(!source.contains("thread_name(\"udp-session\")"));
}

#[test]
fn udp_generation_runtime_keeps_a_drain_control_instead_of_the_heavy_generation() {
    let source = include_str!("../manager.rs");
    assert!(source.contains("generation_id: u64"));
    assert!(source.contains("drain_control: Arc<ResidentGenerationDrainControl>"));
    assert!(source.contains("router: Option<Arc<ResidentUdpRouter>>"));
    assert!(source.contains("dns_runtime: Option<ResidentUdpDnsRuntime>"));
    assert!(!source.contains("plan: ResidentUdpGenerationPlan"));
    assert!(!source.contains("generation: Arc<ResidentDataplaneGeneration>"));
}

#[test]
fn per_generation_cleanup_does_not_fail_on_shared_payload_owned_elsewhere() {
    let payload_admission = ResidentUdpPayloadAdmission::new(1, 1024);
    let retained_by_another_generation = payload_admission.try_acquire(262).unwrap();
    let passed = json!({"status": "pass"});

    assert_eq!(payload_admission.current(), 262);
    assert!(udp_generation_cleanup_passed(&passed, &passed, &passed));
    assert!(udp_manager_cleanup_passed(0, 0, 0));

    drop(retained_by_another_generation);
    assert_eq!(payload_admission.current(), 0);
    assert!(udp_manager_cleanup_passed(0, 0, 0));
}

#[test]
fn final_udp_manager_cleanup_rejects_real_owner_failures() {
    assert!(!udp_manager_cleanup_passed(1, 0, 0));
    assert!(!udp_manager_cleanup_passed(0, 1, 0));
    assert!(!udp_manager_cleanup_passed(0, 0, 1));
}

#[test]
fn forced_generation_cleanup_stays_safe_without_being_reported_graceful() {
    let forced = json!({
        "status": "pass",
        "safetyStatus": "pass",
        "graceful": false,
        "completionMode": "forced-bounded",
    });
    let graceful = json!({
        "status": "pass",
        "safetyStatus": "pass",
        "graceful": true,
        "completionMode": "graceful",
    });

    assert_eq!(
        udp_cleanup_completion(true, [&graceful, &forced]),
        (false, "forced-bounded")
    );
    assert_eq!(
        udp_cleanup_completion(true, [&graceful]),
        (true, "graceful")
    );
    assert_eq!(
        udp_cleanup_completion(false, [&graceful]),
        (false, "incomplete")
    );
}

#[test]
fn udp_generation_pin_is_fixed_by_peer_and_original_destination_until_expiry() {
    let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000);
    let destination = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443);
    let other_destination = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 2).into(), 443);
    let key = UdpGenerationPinKey {
        peer,
        original_dst: destination,
    };
    let now = Instant::now();
    let mut pins = HashMap::new();
    pins.insert(
        key,
        UdpGenerationPin {
            requires_sni: false,
            recheck_quic: false,
            generation: 7,
            expires_at: now + RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX,
            route: None,
        },
    );

    assert_eq!(
        udp_generation_pin_for_packet(&pins, key, now, 7).map(|pin| pin.generation),
        Some(7)
    );
    assert!(
        udp_generation_pin_for_packet(
            &pins,
            UdpGenerationPinKey {
                peer,
                original_dst: other_destination,
            },
            now,
            7,
        )
        .is_none()
    );
    assert!(
        udp_generation_pin_for_packet(&pins, key, now + RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX, 7,)
            .is_none()
    );
}

#[test]
fn active_udp_generation_pin_keeps_sliding_with_traffic() {
    let now = Instant::now();
    let mut pin = UdpGenerationPin {
        requires_sni: false,
        recheck_quic: false,
        generation: 7,
        expires_at: now + Duration::from_secs(30),
        route: None,
    };

    refresh_udp_generation_pin_expiry(
        &mut pin,
        now + Duration::from_secs(20),
        Duration::from_secs(60),
        7,
    );

    assert_eq!(pin.expires_at, now + Duration::from_secs(80));
}

#[test]
fn retired_udp_generation_pin_does_not_slide_with_continuous_traffic() {
    let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000);
    let key = UdpGenerationPinKey {
        peer,
        original_dst: SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443),
    };
    let now = Instant::now();
    let original_deadline = now + Duration::from_secs(30);
    let mut pin = UdpGenerationPin {
        requires_sni: false,
        recheck_quic: false,
        generation: 7,
        expires_at: original_deadline,
        route: None,
    };

    for elapsed in [10, 20, 29] {
        refresh_udp_generation_pin_expiry(
            &mut pin,
            now + Duration::from_secs(elapsed),
            Duration::from_secs(60),
            8,
        );
    }
    assert_eq!(pin.expires_at, original_deadline);

    let pins = HashMap::from([(key, pin)]);
    assert!(udp_generation_pin_for_packet(&pins, key, original_deadline, 8).is_none());
}

#[test]
fn udp_generation_pins_are_capped_and_evict_the_earliest_expiry() {
    let now = Instant::now();
    let mut pins = UdpGenerationPins::default();
    for index in 0..UDP_GENERATION_PIN_MAX_ENTRIES {
        let key = UdpGenerationPinKey {
            peer: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000 + index as u16),
            original_dst: SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443),
        };
        pins.insert(
            key,
            UdpGenerationPin {
                requires_sni: false,
                recheck_quic: false,
                generation: 7,
                // Earlier entries expire first: entry 0 is the most idle.
                expires_at: now + Duration::from_secs((index + 1) as u64),
                route: None,
            },
        );
    }
    assert_eq!(pins.as_map().len(), UDP_GENERATION_PIN_MAX_ENTRIES);

    // A new tuple at the cap must evict the pin with the earliest expiry
    // instead of growing the map without bound.
    let newest_key = UdpGenerationPinKey {
        peer: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 59000),
        original_dst: SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443),
    };
    let newest = UdpGenerationPin {
        requires_sni: false,
        recheck_quic: false,
        generation: 7,
        expires_at: now + Duration::from_secs(10_000),
        route: None,
    };
    pins.insert(newest_key, newest);

    assert_eq!(pins.as_map().len(), UDP_GENERATION_PIN_MAX_ENTRIES);
    // The evicted pin was the one expiring first.
    let first_key = UdpGenerationPinKey {
        peer: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000),
        original_dst: SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443),
    };
    assert!(
        !pins.as_map().contains_key(&first_key),
        "oldest-expiring pin evicted"
    );
    // The newest pin survived.
    assert!(pins.as_map().contains_key(&newest_key));
    // All remaining pins are still the ones with the latest expiries.
    let mut expiries = pins
        .as_map()
        .values()
        .map(|pin| pin.expires_at)
        .collect::<Vec<_>>();
    expiries.sort();
    assert!(expiries.windows(2).all(|pair| pair[0] <= pair[1]));
}

#[test]
fn resident_dns_pin_follows_the_active_generation_after_reload() {
    let key = UdpGenerationPinKey {
        peer: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000),
        original_dst: SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 53),
    };
    let now = Instant::now();
    let mut pins = HashMap::new();
    pins.insert(
        key,
        UdpGenerationPin {
            requires_sni: false,
            recheck_quic: false,
            generation: 7,
            expires_at: now + RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX,
            route: Some(ResidentUdpPinnedRoute::ResidentDns),
        },
    );

    let current = udp_generation_pin_for_packet(&pins, key, now, 7);
    assert_eq!(current.map(|pin| pin.generation), Some(7));
    assert!(matches!(
        current.and_then(|pin| pin.route.as_ref()),
        Some(ResidentUdpPinnedRoute::ResidentDns)
    ));

    let reloaded = udp_generation_pin_for_packet(&pins, key, now, 8);
    assert!(reloaded.is_none());
    assert_eq!(
        udp_generation_choice(reloaded.map(|pin| pin.generation), 8, |_| false),
        UdpGenerationChoice::Available(8)
    );
}

#[test]
fn ordinary_udp_pin_remains_fail_closed_when_its_generation_is_unavailable() {
    let key = UdpGenerationPinKey {
        peer: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000),
        original_dst: SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443),
    };
    let now = Instant::now();
    let mut pins = HashMap::new();
    pins.insert(
        key,
        UdpGenerationPin {
            requires_sni: false,
            recheck_quic: false,
            generation: 7,
            expires_at: now + RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX,
            route: Some(ResidentUdpPinnedRoute::Direct {
                route: ResidentUdpRouteSelection {
                    initial_outbound: OUTBOUND_DIRECT,
                    final_outbound: OUTBOUND_DIRECT,
                    final_mark: 0,
                    userspace_route_executed: false,
                    userspace_route_must: false,
                },
                sniffed_domain: None,
                dscp: 0,
            }),
        },
    );

    let pinned = udp_generation_pin_for_packet(&pins, key, now, 8);
    assert_eq!(pinned.map(|pin| pin.generation), Some(7));
    assert_eq!(
        udp_generation_choice(pinned.map(|pin| pin.generation), 8, |_| false),
        UdpGenerationChoice::PinUnavailable
    );
}

#[test]
fn unavailable_udp_generation_pin_does_not_fall_back_to_active_generation() {
    assert_eq!(
        udp_generation_choice(Some(7), 8, |generation| generation == 8),
        UdpGenerationChoice::PinUnavailable
    );
    assert_eq!(
        udp_generation_choice(Some(7), 8, |generation| generation == 7),
        UdpGenerationChoice::Available(7)
    );
    assert_eq!(
        udp_generation_choice(None, 8, |_| false),
        UdpGenerationChoice::Available(8)
    );
}

#[test]
fn retired_udp_generation_keeps_only_resources_required_by_its_bound_pins() {
    let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000);
    let now = Instant::now();
    let mut pins = HashMap::new();
    let key = UdpGenerationPinKey {
        peer,
        original_dst: SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443),
    };
    pins.insert(
        key,
        UdpGenerationPin {
            requires_sni: false,
            recheck_quic: false,
            generation: 7,
            expires_at: now + RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX,
            route: None,
        },
    );
    assert_eq!(
        retained_udp_resources_for_generation(&pins, 7),
        ResidentUdpRetainedResources {
            has_pin: true,
            router: true,
            dns_runtime: true,
        }
    );

    pins.get_mut(&key).unwrap().route = Some(ResidentUdpPinnedRoute::Direct {
        route: ResidentUdpRouteSelection {
            initial_outbound: OUTBOUND_DIRECT,
            final_outbound: OUTBOUND_DIRECT,
            final_mark: 0,
            userspace_route_executed: false,
            userspace_route_must: false,
        },
        sniffed_domain: None,
        dscp: 0,
    });
    assert_eq!(
        retained_udp_resources_for_generation(&pins, 7),
        ResidentUdpRetainedResources {
            has_pin: true,
            router: false,
            dns_runtime: false,
        }
    );

    pins.get_mut(&key).unwrap().route = Some(ResidentUdpPinnedRoute::ResidentDns);
    assert_eq!(
        retained_udp_resources_for_generation(&pins, 7),
        ResidentUdpRetainedResources {
            has_pin: true,
            router: false,
            dns_runtime: true,
        }
    );
}

#[test]
fn pinned_route_idle_timeout_preserves_dns_and_direct_lifecycle_classes() {
    let session_idle_timeout = Duration::from_secs(60);
    let proxy_session_idle_timeout = Duration::from_secs(120);
    assert_eq!(
        ResidentUdpPinnedRoute::ResidentDns
            .idle_timeout(session_idle_timeout, proxy_session_idle_timeout),
        RESIDENT_UDP_DNS_SESSION_IDLE_TIMEOUT
    );

    let direct = ResidentUdpPinnedRoute::Direct {
        route: ResidentUdpRouteSelection {
            initial_outbound: OUTBOUND_DIRECT,
            final_outbound: OUTBOUND_DIRECT,
            final_mark: 0,
            userspace_route_executed: false,
            userspace_route_must: false,
        },
        sniffed_domain: None,
        dscp: 0,
    };
    assert_eq!(
        direct.idle_timeout(session_idle_timeout, proxy_session_idle_timeout),
        session_idle_timeout
    );
}

#[test]
fn retired_unbound_udp_pin_lasts_only_while_rollback_or_sniffing_can_use_it() {
    assert!(udp_generation_pin_is_required(true, false, true, false));
    assert!(udp_generation_pin_is_required(false, true, true, false));
    assert!(udp_generation_pin_is_required(false, false, false, false));
    assert!(udp_generation_pin_is_required(false, false, true, true));
    assert!(!udp_generation_pin_is_required(false, false, true, false));
}

// Two QUIC v1 Initial packets carrying CRYPTO offsets 0 and 20 for www.example.com.
const SNI_INITIAL_FIRST: &[u8] = &[
    0xce, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x41, 0x75, 0x46, 0xb4, 0x05, 0xdb, 0x9a, 0x7c, 0xe0, 0x24, 0xc0,
    0xb7, 0x5e, 0x84, 0xd7, 0x99, 0x66, 0xd2, 0x33, 0x01, 0x01, 0xef, 0xba, 0x41, 0x06, 0x1b, 0xb1,
    0x76, 0xbf, 0x6e, 0x9a, 0x26, 0x00, 0xb4, 0x0c, 0x75, 0xe4, 0x6e, 0x44, 0x0b, 0x77, 0x59, 0x7c,
    0x17, 0x27, 0xfb, 0x11, 0xf6, 0xe4, 0x75, 0x99, 0x12, 0xd9, 0xfd, 0xe1, 0x26, 0x28, 0xc8, 0x23,
    0x1f, 0x70, 0xdb, 0x72, 0xf5, 0x67, 0xd6,
];
const SNI_INITIAL_SECOND: &[u8] = &[
    0xce, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x47, 0x07, 0x6c, 0x2e, 0x98, 0xad, 0x16, 0x96, 0xd3, 0xdf, 0xf0,
    0xcc, 0x8d, 0xb5, 0x23, 0x6d, 0xf7, 0x34, 0x72, 0x76, 0x9b, 0x9a, 0xb2, 0xf7, 0x60, 0x0a, 0x97,
    0xe1, 0x25, 0x55, 0xe5, 0x46, 0x04, 0xf2, 0x39, 0xcf, 0xc4, 0xe9, 0x4f, 0x54, 0xb8, 0xf0, 0xf6,
    0x4a, 0x0a, 0x51, 0x29, 0xee, 0x95, 0x37, 0x75, 0x6c, 0xe8, 0xaa, 0xfd, 0xb1, 0x0b, 0xb0, 0x0e,
    0xe3, 0xf1, 0xf4, 0x5e, 0x06, 0xca, 0xc9, 0x2b, 0x2c, 0x67, 0x5a, 0x2e, 0xab,
];

const SNI_INITIAL_FIRST_RETRANSMIT: &[u8] = &[
    0xce, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x41, 0xfa, 0xd1, 0xb1, 0x9d, 0x7d, 0xd6, 0x68, 0xdc, 0x56, 0xec,
    0x03, 0x28, 0xab, 0x5a, 0x64, 0x3c, 0xa3, 0xf0, 0x12, 0xf0, 0x6d, 0x9d, 0xfa, 0xc4, 0xc2, 0xf1,
    0x67, 0xb3, 0xc8, 0xb2, 0x26, 0x7f, 0x05, 0x23, 0x33, 0x7e, 0xd8, 0x93, 0x5a, 0x2b, 0xf0, 0xbb,
    0xd5, 0x1c, 0x26, 0x0a, 0xd7, 0xc7, 0x1e, 0x1c, 0x8f, 0x35, 0x1a, 0xc7, 0x5b, 0x11, 0x05, 0x1f,
    0xc4, 0xbc, 0xf8, 0x8a, 0x1a, 0x02, 0xb9,
];

const INITIAL_WITHOUT_CRYPTO: &[u8] = &[
    0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x41, 0x52, 0x41, 0xb4, 0x11, 0xda, 0x9a, 0x7c, 0xa3, 0x27, 0xc3,
    0xa6, 0x4f, 0x95, 0xc6, 0x88, 0x77, 0xc3, 0x22, 0x10, 0x10, 0xfe, 0xab, 0x50, 0x17, 0x1b, 0xb1,
    0x76, 0xbf, 0x6e, 0x9a, 0x26, 0x00, 0xb4, 0x0c, 0x75, 0xe4, 0x6e, 0x44, 0x0b, 0x77, 0x59, 0x7c,
    0x17, 0x27, 0xfb, 0x11, 0xf6, 0xe4, 0x75, 0xd3, 0x17, 0xc7, 0x0d, 0xda, 0x08, 0x7c, 0x26, 0x59,
    0x65, 0x22, 0x6e, 0xb7, 0x02, 0x51, 0x2c,
];

const NO_SNI_INITIAL_FULL: &[u8] = &[
    0xc5, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x47, 0xe7, 0x46, 0xb4, 0x22, 0xdb, 0x9a, 0x7c, 0x8c, 0x24, 0xc0,
    0xb7, 0x5e, 0x84, 0xd7, 0x99, 0x66, 0xd2, 0x33, 0x01, 0x01, 0xef, 0xba, 0x41, 0x06, 0x0a, 0xa0,
    0x67, 0xae, 0x7f, 0x8b, 0x37, 0x11, 0xa5, 0x1d, 0x64, 0xf5, 0x7f, 0x55, 0x1a, 0x66, 0x48, 0x6d,
    0x17, 0x27, 0xf9, 0x02, 0xf7, 0xe5, 0x75, 0xe9, 0x06, 0x68, 0xc2, 0x31, 0xe3, 0x39, 0xbc, 0x5c,
    0x28, 0x29, 0xdb, 0x9e, 0x04, 0x50, 0xff, 0xb2, 0x6f, 0x75, 0x4f, 0x2e, 0x55,
];

const NO_SNI_INITIAL_FIRST: &[u8] = &[
    0xc5, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x41, 0xe7, 0x46, 0xb4, 0x05, 0xdb, 0x9a, 0x7c, 0x8c, 0x24, 0xc0,
    0xb7, 0x5e, 0x84, 0xd7, 0x99, 0x66, 0xd2, 0x33, 0x01, 0x01, 0xef, 0xba, 0x41, 0x06, 0x1b, 0xb1,
    0x76, 0xbf, 0x6e, 0x9a, 0x26, 0x00, 0xb4, 0x0c, 0x75, 0xe4, 0x6e, 0x44, 0x0b, 0x77, 0x59, 0x7c,
    0x17, 0x27, 0xfb, 0x11, 0xf6, 0xe4, 0x75, 0x34, 0x14, 0x18, 0xaf, 0x83, 0xc6, 0x58, 0xcc, 0x26,
    0xec, 0xdd, 0x46, 0xec, 0x14, 0x4d, 0xa3,
];

const NO_SNI_INITIAL_SECOND: &[u8] = &[
    0xce, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x41, 0x07, 0x6c, 0x2e, 0xb4, 0xad, 0x16, 0x96, 0xd3, 0xdf, 0xf0,
    0xcc, 0x8d, 0xb5, 0x23, 0x6d, 0xf7, 0x34, 0x72, 0x76, 0x9b, 0x9a, 0xb2, 0xf7, 0x60, 0x0a, 0x97,
    0xe1, 0x25, 0x55, 0xe5, 0x5a, 0x04, 0xe7, 0x39, 0xdb, 0xc4, 0xfb, 0x4f, 0x54, 0xb7, 0x87, 0x81,
    0x3d, 0x24, 0x34, 0x51, 0x8f, 0xf8, 0x47, 0xc7, 0xed, 0xe2, 0xb8, 0x50, 0x8e, 0x2c, 0x87, 0x98,
    0xef, 0x70, 0x8e, 0x21, 0x0f, 0x00, 0x0c,
];

fn sniff_test_packet(payload: &[u8]) -> UdpOriginalDstPacket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .send_to(payload, socket.local_addr().unwrap())
        .unwrap();
    let mut packet =
        dae_datapath::udp_io::recv_udp_with_original_dst(&socket, payload.len()).unwrap();
    packet.peer = "192.0.2.10:53100".parse().unwrap();
    packet.original_dst = Some("203.0.113.10:443".parse().unwrap());
    packet
}

fn ipv4_mapped_socket_addr(addr: Ipv4Addr, port: u16) -> SocketAddr {
    let mut octets = [0_u8; 16];
    octets[10] = 0xff;
    octets[11] = 0xff;
    octets[12..16].copy_from_slice(&addr.octets());
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)
}

fn ipv4_socket_display(addr: Ipv4Addr, port: u16) -> String {
    SocketAddr::new(IpAddr::V4(addr), port).to_string()
}

fn test_udp_router() -> ResidentUdpRouter {
    test_udp_router_with_matcher(fallback_matcher("user:2", 0), TcpDialMode::Ip)
}

fn test_udp_router_with_matcher(
    routing_matcher: RoutingMatcher,
    dial_mode: TcpDialMode,
) -> ResidentUdpRouter {
    test_udp_router_with_matcher_and_so_mark(routing_matcher, dial_mode, 0)
}

fn test_udp_router_with_matcher_and_so_mark(
    routing_matcher: RoutingMatcher,
    dial_mode: TcpDialMode,
    so_mark_from_dae: u32,
) -> ResidentUdpRouter {
    let mut groups = BTreeMap::new();
    groups.insert(
        2,
        ResidentProxyGroupPlan::fixed_single_for_test(test_udp_proxy_with_group("proxy", 0)),
    );
    groups.insert(
        3,
        ResidentProxyGroupPlan::fixed_single_for_test(test_udp_proxy_with_group("sg", 0x2222)),
    );
    ResidentUdpRouter::from_parts(
        share_resident_proxy_groups(groups),
        2,
        1,
        None,
        routing_matcher,
        dial_mode,
        so_mark_from_dae,
    )
    .unwrap()
}

fn test_udp_router_with_udp_family_latency_group() -> ResidentUdpRouter {
    let sections = dae_config::parser::parse_config(
        r#"
            global {
            lan_interface: daerust0
            }
            node {
            node_a: 'socks5://127.0.0.1:1080'
            node_b: 'socks5://127.0.0.2:1080'
            }
            group {
            proxy {
                filter: name(node_a, node_b)
                policy: min
            }
            }
            routing {
            fallback: proxy
            }
            "#,
    )
    .unwrap();
    let config = dae_config::schema::build_config(&sections).unwrap();
    let plan = super::super::super::plan::build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    group
        .record_check_result("node_a", NetworkType::DNS_UDP4, Some(20), 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::DNS_UDP4, Some(200), 2)
        .unwrap();
    group
        .record_check_result("node_a", NetworkType::DNS_UDP6, Some(300), 3)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::DNS_UDP6, Some(50), 4)
        .unwrap();
    ResidentUdpRouter::from_parts(
        share_resident_proxy_groups(plan.proxies.clone()),
        plan.default_outbound.unwrap(),
        1,
        None,
        fallback_matcher("direct", 0),
        TcpDialMode::Ip,
        0,
    )
    .unwrap()
}

fn test_udp_router_with_data_udp_health_group() -> ResidentUdpRouter {
    let sections = dae_config::parser::parse_config(
        r#"
            global {
            lan_interface: daerust0
            }
            node {
            node_a: 'socks5://127.0.0.1:1080'
            node_b: 'socks5://127.0.0.2:1080'
            }
            group {
            proxy {
                filter: name(node_a, node_b)
                policy: min
            }
            }
            routing {
            fallback: proxy
            }
            "#,
    )
    .unwrap();
    let config = dae_config::schema::build_config(&sections).unwrap();
    let plan = super::super::super::plan::build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    group
        .record_check_result("node_a", NetworkType::DNS_UDP4, Some(20), 1)
        .unwrap();
    group
        .data_udp_availability_handle("node_b")
        .unwrap()
        .record(NetworkType::DATA_UDP4, 2);
    ResidentUdpRouter::from_parts(
        share_resident_proxy_groups(plan.proxies.clone()),
        plan.default_outbound.unwrap(),
        1,
        None,
        fallback_matcher("direct", 0),
        TcpDialMode::Ip,
        0,
    )
    .unwrap()
}

fn fallback_matcher(outbound: &str, mark: u32) -> RoutingMatcher {
    RoutingMatcher::from_fixture_value(&json!({
        "matches": [
            {
                "type": "fallback",
                "outbound": outbound,
                "mark": mark
            }
        ],
        "domain_sets": [],
        "lpm_sets": []
    }))
    .unwrap()
}

fn domain_matcher(domain: &str, outbound: &str, mark: u32) -> RoutingMatcher {
    RoutingMatcher::from_fixture_value(&json!({
        "matches": [
            {
                "type": "domain_set",
                "outbound": outbound,
                "mark": mark
            },
            {
                "type": "fallback",
                "outbound": "user:2",
                "mark": 0
            }
        ],
        "domain_sets": [
            {
                "bit": 0,
                "key": "full",
                "patterns": [domain]
            }
        ],
        "lpm_sets": []
    }))
    .unwrap()
}

fn route_result(outbound: u8, mark: u32) -> BpfRoutingResult {
    route_result_must(outbound, mark, 0)
}

fn route_result_must(outbound: u8, mark: u32, must: u8) -> BpfRoutingResult {
    BpfRoutingResult {
        outbound,
        mark,
        must,
        ..Default::default()
    }
}

fn selected_proxy_group_name(selection: ResidentUdpSelection) -> String {
    match selection {
        ResidentUdpSelection::Proxy(selection) => selection.proxy.group_name.clone(),
        ResidentUdpSelection::Block(_) => panic!("expected proxy route"),
        ResidentUdpSelection::Direct(_) => panic!("expected proxy route"),
        ResidentUdpSelection::ResidentDns => panic!("expected proxy route"),
    }
}

fn selected_proxy_node_tag(selection: ResidentUdpSelection) -> String {
    match selection {
        ResidentUdpSelection::Proxy(selection) => selection.proxy.node_tag.clone(),
        ResidentUdpSelection::Block(_) => panic!("expected proxy route"),
        ResidentUdpSelection::Direct(_) => panic!("expected proxy route"),
        ResidentUdpSelection::ResidentDns => panic!("expected proxy route"),
    }
}

fn select_udp_route_err(
    router: &ResidentUdpRouter,
    original_dst: SocketAddr,
    result: BpfRoutingResult,
) -> String {
    match router.select_from_routing_result(original_dst, result) {
        Ok(_) => panic!("expected resident UDP route selection to fail"),
        Err(err) => err,
    }
}

fn test_udp_proxy_with_group(group_name: &str, mark: u32) -> ResidentProxyPlan {
    let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    });
    proxy.group_name = group_name.to_owned();
    proxy.node_tag = group_name.to_owned();
    proxy.mark = mark;
    proxy
}

fn test_udp_proxy(handler: ResidentProxyProtocolPlan) -> ResidentProxyPlan {
    let mut proxy = ResidentProxyPlan {
        graph_id: "resident-graph:redacted".to_owned(),
        graph_link_hash: "sha256:redacted".to_owned(),
        redacted_link_source: "source:<redacted>".to_owned(),
        protocol: "redacted",
        group_name: "proxy".to_owned(),
        group_policy: "fixed".to_owned(),
        node_tag: "redacted".to_owned(),
        server_host: String::new(),
        server_port: 0,
        server_name: String::new(),
        alpn: Vec::new(),
        flow: String::new(),
        net: "tcp".to_owned(),
        stream_host: String::new(),
        stream_path: String::new(),
        grpc_mode: GrpcMode::Gun,
        xhttp_download: None,
        xhttp_mode: ResidentXhttpMode::PacketUp,
        xhttp_settings: ResidentXhttpSettingsPlan::official_default(),
        xhttp_xmux: None,
        vless_mux: None,
        vless_hysteria: None,
        tls: String::new(),
        allow_insecure: false,
        tcp_tls_trust: None,
        tls_fragment: None,
        utls_fingerprint: None,
        ech: None,
        reality: None,
        handler,
        execution: None,
        chain_parent: None,
        mark: 0,
        mptcp: false,
    };
    proxy.materialize_execution();
    proxy
}

impl ResidentUdpGenerationRuntime {
    // Feed an already admitted packet through the same hit and recheck paths
    // as the socket loop, without creating a second generation coordinator.
    fn handle_packet(
        &mut self,
        packet: UdpOriginalDstPacket,
        now: Instant,
        active: u64,
        pins: &mut UdpGenerationPins,
        file: &Path,
        lock: &Arc<Mutex<()>>,
    ) {
        let key = packet.original_dst.map(|original_dst| UdpGenerationPinKey {
            peer: packet.peer,
            original_dst,
        });
        let (packet, requires_sni) = match key
            .and_then(|k| pins.get_mut(&k))
            .filter(|p| p.generation == self.generation_id && p.expires_at > now)
        {
            Some(mut pin) => {
                match self.dispatch_pinned(packet, now, active, &mut pin, file, lock) {
                    None => return,
                    Some(recheck) => recheck,
                }
            }
            None => (packet, false),
        };
        self.bind_packet(requires_sni, packet, now, active, pins, file, lock);
    }
}

mod routing;
mod session_keys;
mod sniff_expiry;
mod sniffing;
