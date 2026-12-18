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

#[tokio::test]
async fn udp_sniff_manager_applies_domain_block_after_short_or_crypto_less_first_packet() {
    let mut fixture = crate::generation_tests::Fixture::new();
    let generation = fixture.next();
    let generation_id = generation.id.get();
    let event_file = fixture.owner.event_file();
    let event_lock = fixture.owner.event_lock();
    let mut runtime = ResidentUdpGenerationRuntime::start(
        &generation,
        &event_file,
        &event_lock,
        &Arc::new(AtomicUsize::new(0)),
        &Arc::new(ResidentUdpSessionAdmission::new(None)),
        &Arc::new(tokio::sync::Notify::new()),
    );
    let mut router = test_udp_router_with_matcher(
        domain_matcher("www.example.com", "block", 0),
        TcpDialMode::DomainPlusPlus,
    );
    router.test_routing_result = Some(route_result(2, 0));
    runtime.router = Some(Arc::new(router));
    runtime.sniffers =
        UdpSnifferTable::new(Duration::from_secs(1), Arc::clone(&generation.metrics));
    let now = Instant::now();

    for (port, first) in [(53100, &[0x40; 3][..]), (53101, INITIAL_WITHOUT_CRYPTO)] {
        let mut pins = UdpGenerationPins::default();
        let mut packet = sniff_test_packet(first);
        packet.peer.set_port(port);
        let key = UdpGenerationPinKey {
            peer: packet.peer,
            original_dst: packet.original_dst.unwrap(),
        };
        runtime.handle_packet(
            packet,
            now,
            generation_id,
            &mut pins,
            &event_file,
            &event_lock,
        );
        let pin = pins.get(&key).unwrap();
        if first == INITIAL_WITHOUT_CRYPTO {
            assert!(pin.route.is_none());
            assert!(runtime.has_pending_sniffer(key));
        } else {
            assert!(matches!(
                pin.route,
                Some(ResidentUdpPinnedRoute::Proxy { .. })
            ));
            assert!(pin.recheck_quic);
            let retained = retained_udp_resources_for_generation(pins.as_map(), generation_id);
            assert!(retained.router && retained.dns_runtime);
        }

        // The CRYPTO-less Initial uses packet number zero too. Send the nonzero
        // fragment first, then use a distinct packet number for the prefix.
        let hello_packets = if first == INITIAL_WITHOUT_CRYPTO {
            [SNI_INITIAL_SECOND, SNI_INITIAL_FIRST_RETRANSMIT]
        } else {
            [SNI_INITIAL_FIRST, SNI_INITIAL_SECOND]
        };
        for payload in hello_packets {
            let mut packet = sniff_test_packet(payload);
            packet.peer.set_port(port);
            runtime.handle_packet(
                packet,
                now,
                generation_id,
                &mut pins,
                &event_file,
                &event_lock,
            );
        }
        let pin = pins.get(&key).unwrap();
        let Some(ResidentUdpPinnedRoute::Block { sniffed_domain, .. }) = pin.route.as_ref() else {
            panic!("a resolved ClientHello must apply the configured domain block");
        };
        assert_eq!(sniffed_domain.as_deref(), Some("www.example.com"));
        assert!(!pin.recheck_quic);
    }
    assert_eq!(runtime.shutdown().await["status"], "pass");
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
}

#[test]
fn udp_sniff_complete_client_hello_without_sni_has_the_same_route_when_split() {
    let router = test_udp_router_with_matcher(
        domain_matcher("www.example.com", "block", 0),
        TcpDialMode::DomainPlusPlus,
    );
    for payloads in [
        &[NO_SNI_INITIAL_FULL][..],
        &[NO_SNI_INITIAL_FIRST, NO_SNI_INITIAL_SECOND],
    ] {
        let mut sniffers = UdpSnifferTable::new(Duration::from_secs(1), Arc::default());
        for (index, payload) in payloads.iter().enumerate() {
            let packet = sniff_test_packet(payload);
            let peer = packet.peer;
            let dst = packet.original_dst.unwrap();
            let decision = udp_sniff_reroute_decision(
                packet,
                &router,
                dst,
                route_result(2, 0),
                &mut sniffers,
                Instant::now(),
                &mut Vec::new(),
                false,
            );
            if index + 1 < payloads.len() {
                assert!(matches!(decision, UdpSniffDecision::Pending));
                continue;
            }
            let UdpSniffDecision::Ready(ready) = decision else {
                panic!("the full ClientHello must finish sniffing");
            };
            assert_eq!(ready.packets.len(), payloads.len());
            assert!(ready.sniffed_domain.is_empty());
            assert!(!ready.requires_sni && !ready.recheck_quic);
            assert!(matches!(
                router.select_from_routing_result_with_domain(peer, dst, ready.initial, ""),
                Ok(ResidentUdpSelection::Proxy(_))
            ));
        }
    }
}

#[tokio::test]
async fn udp_sniff_timeout_after_provisional_route_only_dispatches_optional_flows() {
    let mut fixture = crate::generation_tests::Fixture::new();
    let generation = fixture.next();
    let generation_id = generation.id.get();
    let event_file = fixture.owner.event_file();
    let event_lock = fixture.owner.event_lock();
    let mut runtime = ResidentUdpGenerationRuntime::start(
        &generation,
        &event_file,
        &event_lock,
        &Arc::new(AtomicUsize::new(0)),
        &Arc::new(ResidentUdpSessionAdmission::new(None)),
        &Arc::new(tokio::sync::Notify::new()),
    );
    let timeout = Duration::from_millis(100);
    runtime.sniffers = UdpSnifferTable::new(timeout, Arc::clone(&generation.metrics));
    let mut pins = UdpGenerationPins::default();

    for (port, matcher, requires_sni) in [
        (53100, fallback_matcher("user:2", 0), false),
        (53101, domain_matcher("www.example.com", "block", 0), true),
    ] {
        let mut router = test_udp_router_with_matcher(matcher, TcpDialMode::DomainPlusPlus);
        router.test_routing_result = Some(route_result(2, 0));
        runtime.router = Some(Arc::new(router));
        let now = Instant::now();
        let mut short = sniff_test_packet(&[0x40; 3]);
        short.peer.set_port(port);
        let key = UdpGenerationPinKey {
            peer: short.peer,
            original_dst: short.original_dst.unwrap(),
        };
        runtime.handle_packet(
            short,
            now,
            generation_id,
            &mut pins,
            &event_file,
            &event_lock,
        );
        let pin = pins.get(&key).unwrap();
        assert!(matches!(
            pin.route,
            Some(ResidentUdpPinnedRoute::Proxy { .. })
        ));
        assert!(pin.recheck_quic);
        let queued = generation.metrics.snapshot()["udpSessionDispatchQueued"]
            .as_u64()
            .unwrap();

        for payload in [SNI_INITIAL_FIRST, &[0x40; 9]] {
            let mut packet = sniff_test_packet(payload);
            packet.peer = key.peer;
            runtime.handle_packet(
                packet,
                now,
                generation_id,
                &mut pins,
                &event_file,
                &event_lock,
            );
            let pin = pins.get(&key).unwrap();
            assert!(pin.route.is_none());
            assert!(!pin.recheck_quic);
            assert!(runtime.has_pending_sniffer(key));
        }
        assert_eq!(
            generation.metrics.snapshot()["udpSessionDispatchQueued"],
            queued
        );
        assert_eq!(runtime.sniffers.next_expiry(), Some(now + timeout));
        runtime.dispatch_expired_sniffers(
            now + timeout,
            generation_id,
            &mut pins,
            &event_file,
            &event_lock,
        );

        let pin = pins.get(&key).unwrap();
        assert!(!runtime.has_pending_sniffer(key));
        assert_eq!(pin.requires_sni, requires_sni);
        assert!(!pin.recheck_quic);
        if requires_sni {
            assert!(pin.route.is_none());
        } else {
            let Some(ResidentUdpPinnedRoute::Proxy {
                route,
                sniffed_domain,
                ..
            }) = &pin.route
            else {
                panic!("optional sniffing must restore the fallback route on expiry");
            };
            assert_eq!(route.final_outbound, 2);
            assert!(sniffed_domain.is_none());
        }
        assert_eq!(
            generation.metrics.snapshot()["udpSessionDispatchQueued"],
            queued + if requires_sni { 0 } else { 2 }
        );
    }

    let metrics = generation.metrics.snapshot();
    assert_eq!(metrics["udpSniffTimeoutFallback"], 1);
    assert_eq!(metrics["udpSniffTimeoutRejected"], 1);
    assert_eq!(runtime.shutdown().await["status"], "pass");
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
}

#[tokio::test]
async fn udp_sniff_recognizes_real_quinn_retry_initial_on_the_same_tuple() {
    use dae_outbound::shared_transport::test_support::{
        boring_quic_client_endpoint, boring_quic_server_config, boring_quic_server_endpoint,
        self_signed_tls_identity,
    };
    use dae_outbound_quic::boring_quic::{BoringQuicClientPolicy, build_boring_quic_client_config};
    use dae_sniffing::QuicInitialSni;

    let loopback = "127.0.0.1:0".parse().unwrap();
    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    let server_config =
        boring_quic_server_config(&identity, &[b"h3".to_vec()], Arc::default()).unwrap();
    let server = boring_quic_server_endpoint(server_config, loopback).unwrap();
    let server_addr = server.local_addr().unwrap();
    let mut client = boring_quic_client_endpoint(loopback).unwrap();
    let client_addr = client.local_addr().unwrap();
    let policy = BoringQuicClientPolicy::new([b"h3"])
        .unwrap()
        .allow_insecure(true);
    client.set_default_client_config(
        build_boring_quic_client_config(&policy, Arc::default()).unwrap(),
    );
    let relay = tokio::net::UdpSocket::bind(loopback).await.unwrap();
    let connecting = client
        .connect(relay.local_addr().unwrap(), "localhost")
        .unwrap();

    time::timeout(Duration::from_secs(5), async {
        let mut buffer = [0; 8192];
        let (len, source) = relay.recv_from(&mut buffer).await.unwrap();
        assert_eq!(source, client_addr);
        let mut sniffer = QuicInitialSniffer::default();
        assert!(matches!(
            sniffer.inspect(&buffer[..len]),
            Ok(_) | Err(dae_sniffing::SniffingError::NeedMore)
        ));
        assert!(sniffer.has_initial());
        relay.send_to(&buffer[..len], server_addr).await.unwrap();

        let incoming = server.accept().await.unwrap();
        assert!(incoming.may_retry());
        incoming.retry().unwrap();
        let retry_len = loop {
            let (len, source) = relay.recv_from(&mut buffer).await.unwrap();
            if source == server_addr {
                break len;
            }
            assert_eq!(source, client_addr);
        };

        relay
            .send_to(&buffer[..retry_len], client_addr)
            .await
            .unwrap();

        loop {
            let (len, source) = relay.recv_from(&mut buffer).await.unwrap();
            assert_eq!(source, client_addr);
            let result = sniffer.inspect(&buffer[..len]);
            relay.send_to(&buffer[..len], server_addr).await.unwrap();
            if sniffer.restarted() && result == Ok(QuicInitialSni::Name("localhost".into())) {
                break;
            }
        }
        let incoming = server.accept().await.unwrap();
        assert!(incoming.remote_address_validated());
        incoming.refuse();
        drop(connecting);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn udp_sniff_same_tuple_new_quinn_connection_has_no_old_domain() {
    use dae_outbound::shared_transport::test_support::boring_quic_client_endpoint;
    use dae_outbound_quic::boring_quic::{BoringQuicClientPolicy, build_boring_quic_client_config};
    use dae_sniffing::{QuicInitialSni, SniffingError};

    async fn receive_initial(socket: &tokio::net::UdpSocket, expected_peer: SocketAddr) -> Vec<u8> {
        let mut buffer = [0; 4096];
        loop {
            let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
            assert_eq!(peer, expected_peer);
            if QuicInitialSniffer::looks_like_initial(&buffer[..len]) {
                return buffer[..len].to_vec();
            }
        }
    }

    fn connection_ids(packet: &[u8]) -> (&[u8], &[u8]) {
        let dcid_end = 6 + usize::from(packet[5]);
        let scid_end = dcid_end + 1 + usize::from(packet[dcid_end]);
        (&packet[6..dcid_end], &packet[dcid_end + 1..scid_end])
    }

    let loopback = "127.0.0.1:0".parse().unwrap();
    let relay = tokio::net::UdpSocket::bind(loopback).await.unwrap();
    let destination = relay.local_addr().unwrap();
    let client = boring_quic_client_endpoint(loopback).unwrap();
    let peer = client.local_addr().unwrap();
    // Force the old ClientHello to span several Initials, independent of the
    // crypto provider's default key share. Drop the remainder of its flight.
    let large_alpn = vec![vec![b'x'; 200]; 10];
    let client_config = |alpn: &[Vec<u8>]| {
        let mut transport = quinn::TransportConfig::default();
        transport
            .initial_mtu(1200)
            .mtu_discovery_config(None)
            .initial_rtt(Duration::from_secs(2));
        let policy = BoringQuicClientPolicy::new(alpn)
            .unwrap()
            .allow_insecure(true);
        build_boring_quic_client_config(&policy, Arc::new(transport)).unwrap()
    };

    let (old_first, new_flight) = time::timeout(Duration::from_secs(5), async {
        let old = client
            .connect_with(client_config(&large_alpn), destination, "old.example")
            .unwrap();
        let old_first = receive_initial(&relay, peer).await;
        let mut old_sniffer = QuicInitialSniffer::default();
        assert_eq!(
            old_sniffer.inspect(&old_first),
            Err(SniffingError::NeedMore)
        );
        assert!(old_sniffer.has_initial());
        drop(old);

        let new = client
            .connect_with(client_config(&[b"h3".to_vec()]), destination, "new.example")
            .unwrap();
        let old_ids = connection_ids(&old_first);
        let mut new_sniffer = QuicInitialSniffer::default();
        let mut new_flight = Vec::new();
        loop {
            let packet = receive_initial(&relay, peer).await;
            let new_ids = connection_ids(&packet);
            if new_ids == old_ids {
                continue;
            }
            assert_ne!(new_ids.0, old_ids.0);
            assert_ne!(new_ids.1, old_ids.1);
            let result = new_sniffer.inspect(&packet);
            new_flight.push(packet);
            match result {
                Ok(QuicInitialSni::Name(name)) => {
                    assert_eq!(name, "new.example");
                    break;
                }
                Err(SniffingError::NeedMore) => {}
                other => panic!("unexpected fresh ClientHello result: {other:?}"),
            }
        }
        drop(new);
        (old_first, new_flight)
    })
    .await
    .unwrap();

    let mut fixture = crate::generation_tests::Fixture::new();
    let generation = fixture.next();
    let generation_id = generation.id.get();
    let event_file = fixture.owner.event_file();
    let event_lock = fixture.owner.event_lock();
    let mut runtime = ResidentUdpGenerationRuntime::start(
        &generation,
        &event_file,
        &event_lock,
        &Arc::new(AtomicUsize::new(0)),
        &Arc::new(ResidentUdpSessionAdmission::new(None)),
        &Arc::new(tokio::sync::Notify::new()),
    );
    let wait = Duration::from_millis(100);
    let distinct_domain_routes = RoutingMatcher::from_fixture_value(&json!({
        "matches": [
            {"type": "domain_set", "outbound": "block"},
            {"type": "domain_set", "outbound": "user:3", "mark": 0x3333},
            {"type": "fallback", "outbound": "user:2"}
        ],
        "domain_sets": [
            {"bit": 0, "key": "full", "patterns": ["old.example"]},
            {"bit": 1, "key": "full", "patterns": ["new.example"]}
        ],
        "lpm_sets": []
    }))
    .unwrap();

    for (matcher, requires_sni) in [
        (fallback_matcher("user:2", 0), false),
        (distinct_domain_routes, true),
    ] {
        let mut router = test_udp_router_with_matcher(matcher, TcpDialMode::DomainPlusPlus);
        router.test_routing_result = Some(route_result(2, 0));
        runtime.router = Some(Arc::new(router));
        runtime.sniffers = UdpSnifferTable::new(wait, Arc::clone(&generation.metrics));
        let mut pins = UdpGenerationPins::default();
        let key = UdpGenerationPinKey {
            peer,
            original_dst: destination,
        };
        let now = Instant::now();
        let queued = generation.metrics.snapshot()["udpSessionDispatchQueued"]
            .as_u64()
            .unwrap();
        let submit = |runtime: &mut ResidentUdpGenerationRuntime,
                      pins: &mut UdpGenerationPins,
                      payload: &[u8],
                      at| {
            let mut packet = sniff_test_packet(payload);
            packet.peer = peer;
            packet.original_dst = Some(destination);
            runtime.handle_packet(packet, at, generation_id, pins, &event_file, &event_lock);
        };

        submit(&mut runtime, &mut pins, &old_first, now);
        assert!(runtime.has_pending_sniffer(key));
        for packet in &new_flight {
            submit(
                &mut runtime,
                &mut pins,
                packet,
                now + Duration::from_millis(10),
            );
        }
        assert!(runtime.has_pending_sniffer(key));
        assert_eq!(
            generation.metrics.snapshot()["udpSessionDispatchQueued"],
            queued
        );
        runtime.dispatch_expired_sniffers(
            now + wait,
            generation_id,
            &mut pins,
            &event_file,
            &event_lock,
        );

        let pin = pins.get(&key).unwrap();
        assert_eq!(pin.requires_sni, requires_sni);
        assert!(!runtime.has_pending_sniffer(key));
        if requires_sni {
            assert!(pin.route.is_none());
            assert_eq!(
                generation.metrics.snapshot()["udpSessionDispatchQueued"],
                queued
            );
            for payload in &new_flight {
                submit(&mut runtime, &mut pins, payload, now + wait);
            }
            let Some(ResidentUdpPinnedRoute::Proxy {
                route,
                sniffed_domain,
                ..
            }) = &pins.get(&key).unwrap().route
            else {
                panic!("replaying the new flight after expiry must resolve its own route");
            };
            assert_eq!(route.final_outbound, 3);
            assert_eq!(route.final_mark, 0x3333);
            assert_eq!(sniffed_domain.as_deref(), Some("new.example"));
        } else {
            let Some(ResidentUdpPinnedRoute::Proxy {
                route,
                sniffed_domain,
                ..
            }) = &pin.route
            else {
                panic!("optional sniffing must send the buffered datagrams through fallback");
            };
            assert_eq!(route.final_outbound, 2);
            assert!(sniffed_domain.is_none());
            assert_eq!(
                generation.metrics.snapshot()["udpSessionDispatchQueued"],
                queued + 1 + new_flight.len() as u64
            );
        }
    }
    assert_eq!(runtime.shutdown().await["status"], "pass");
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
}

#[tokio::test]
async fn udp_sniff_expiry_dispatches_without_a_followup_packet() {
    let mut fixture = crate::generation_tests::Fixture::new();
    let generation = fixture.next();
    let event_file = fixture.owner.event_file();
    let event_lock = fixture.owner.event_lock();
    let mut runtime = ResidentUdpGenerationRuntime::start(
        &generation,
        &event_file,
        &event_lock,
        &Arc::new(AtomicUsize::new(0)),
        &Arc::new(ResidentUdpSessionAdmission::new(None)),
        &Arc::new(tokio::sync::Notify::new()),
    );
    let router = Arc::new(test_udp_router_with_matcher(
        fallback_matcher("user:2", 0),
        TcpDialMode::DomainPlusPlus,
    ));
    runtime.router = Some(Arc::clone(&router));
    let generation_id = generation.id.get();
    let mut pins = UdpGenerationPins::default();
    for (outbound, configured_ms, expected_ms) in [
        (2, 100, 100),
        (2, 250, 250),
        (2, 300, 300),
        (OUTBOUND_CONTROL_PLANE_ROUTING, 100, 3000),
    ] {
        runtime.sniffers = UdpSnifferTable::new(
            Duration::from_millis(configured_ms),
            Arc::clone(&generation.metrics),
        );
        let packet = sniff_test_packet(SNI_INITIAL_FIRST);
        let original_dst = packet.original_dst.unwrap();
        let key = UdpGenerationPinKey {
            peer: packet.peer,
            original_dst,
        };
        let before = Instant::now();
        assert!(matches!(
            udp_sniff_reroute_decision(
                packet,
                &router,
                original_dst,
                route_result(outbound, 0),
                &mut runtime.sniffers,
                before,
                &mut Vec::new(),
                false,
            ),
            UdpSniffDecision::Pending
        ));
        let deadline = runtime.sniffers.next_expiry().unwrap();
        assert_eq!(deadline - before, Duration::from_millis(expected_ms));
        pins.insert(
            key,
            UdpGenerationPin {
                requires_sni: false,
                recheck_quic: false,
                generation: generation_id,
                expires_at: deadline + Duration::from_secs(1),
                route: None,
            },
        );
        runtime.dispatch_expired_sniffers(
            deadline,
            generation_id,
            &mut pins,
            &event_file,
            &event_lock,
        );
        assert!(runtime.sniffers.next_expiry().is_none());
        let pin = pins.get(&key).unwrap();
        assert_eq!(pin.route.is_some(), outbound == 2);
        assert_eq!(pin.requires_sni, outbound == OUTBOUND_CONTROL_PLANE_ROUTING);
    }
    assert_eq!(generation.metrics.snapshot()["udpSessionDispatchQueued"], 3);
    assert_eq!(runtime.shutdown().await["status"], "pass");
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
}

#[test]
fn udp_sniff_expiry_retains_packet_order() {
    let router =
        test_udp_router_with_matcher(fallback_matcher("user:2", 257), TcpDialMode::DomainPlusPlus);
    let mut sniffers = UdpSnifferTable::new(Duration::from_secs(1), Arc::default());
    let keepalive = [0x40; 9];
    for payload in [SNI_INITIAL_FIRST, &keepalive] {
        let packet = sniff_test_packet(payload);
        let dst = packet.original_dst.unwrap();
        assert!(matches!(
            udp_sniff_reroute_decision(
                packet,
                &router,
                dst,
                route_result(2, 257),
                &mut sniffers,
                Instant::now(),
                &mut Vec::new(),
                false,
            ),
            UdpSniffDecision::Pending
        ));
    }
    let deadline = sniffers.next_expiry().unwrap();
    assert!(
        sniffers
            .take_expired(deadline - Duration::from_nanos(1))
            .is_empty()
    );
    let expired = sniffers.take_expired(deadline);
    let [(_, ready)] = expired.as_slice() else {
        panic!("one flow must be ready");
    };
    assert!(ready.sniffed_domain.is_empty());
    assert_eq!(ready.initial.mark, 257);
    assert_eq!(ready.initial.outbound, 2);
    assert_eq!(ready.packets.len(), 2);
    assert_eq!(ready.packets[0].payload.as_slice(), SNI_INITIAL_FIRST);
    assert_eq!(ready.packets[1].payload.as_slice(), keepalive);
    assert!(sniffers.take_expired(deadline).is_empty());
}

#[test]
fn udp_sniff_resolves_split_client_hello_and_bypasses_short_datagrams() {
    let router =
        test_udp_router_with_matcher(fallback_matcher("user:2", 0), TcpDialMode::DomainPlusPlus);
    let mut sniffers = UdpSnifferTable::new(Duration::from_secs(1), Arc::default());
    let mut submit = |payload| {
        let packet = sniff_test_packet(payload);
        let dst = packet.original_dst.unwrap();
        udp_sniff_reroute_decision(
            packet,
            &router,
            dst,
            route_result(2, 0),
            &mut sniffers,
            Instant::now(),
            &mut Vec::new(),
            false,
        )
    };
    let UdpSniffDecision::Ready(short) = submit(&[0x40; 3]) else {
        panic!("a short UDP datagram must bypass QUIC sniffing");
    };
    assert_eq!(short.packets.len(), 1);
    assert!(matches!(
        submit(&SNI_INITIAL_FIRST[..25]),
        UdpSniffDecision::Ready(_)
    ));
    assert!(matches!(
        submit(SNI_INITIAL_FIRST),
        UdpSniffDecision::Pending
    ));
    for _ in 0..10 {
        assert!(matches!(submit(&[0x40; 9]), UdpSniffDecision::Pending));
    }
    let UdpSniffDecision::Ready(ready) = submit(SNI_INITIAL_SECOND) else {
        panic!("a ClientHello within the resource budget must complete beyond eight followers");
    };
    assert_eq!(ready.sniffed_domain, "www.example.com");
    assert_eq!(ready.packets.len(), 12);
    assert_eq!(ready.packets[0].payload.as_slice(), SNI_INITIAL_FIRST);
    assert_eq!(ready.packets[11].payload.as_slice(), SNI_INITIAL_SECOND);
    assert!(
        sniffers
            .take_expired(Instant::now() + Duration::from_secs(1))
            .is_empty()
    );
}

#[test]
fn udp_sniff_configured_timeout_controls_a_late_fragment() {
    let router =
        test_udp_router_with_matcher(fallback_matcher("user:2", 0), TcpDialMode::DomainPlusPlus);
    let now = Instant::now();
    for (timeout_ms, expected_sni) in [(250, ""), (300, "www.example.com")] {
        let mut sniffers = UdpSnifferTable::new(Duration::from_millis(timeout_ms), Arc::default());
        let mut submit = |payload, received_at| {
            let packet = sniff_test_packet(payload);
            let dst = packet.original_dst.unwrap();
            udp_sniff_reroute_decision(
                packet,
                &router,
                dst,
                route_result(2, 0),
                &mut sniffers,
                received_at,
                &mut Vec::new(),
                false,
            )
        };
        assert!(matches!(
            submit(SNI_INITIAL_FIRST, now),
            UdpSniffDecision::Pending
        ));
        let UdpSniffDecision::Ready(ready) =
            submit(SNI_INITIAL_SECOND, now + Duration::from_millis(275))
        else {
            panic!("the second packet must complete sniffing or release the expired flight");
        };
        assert_eq!(ready.sniffed_domain, expected_sni);
        assert_eq!(ready.packets.len(), 2);
        assert_eq!(ready.packets[0].payload.as_slice(), SNI_INITIAL_FIRST);
        assert_eq!(ready.packets[1].payload.as_slice(), SNI_INITIAL_SECOND);
    }
}

#[test]
fn udp_sniff_resource_budget_releases_only_routes_that_can_fall_back() {
    let optional = fallback_matcher("user:2", 0);
    let required = domain_matcher("www.example.com", "block", 0);
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let now = Instant::now();
    for (matcher, requires_sni) in [(optional, false), (required, true)] {
        let router = test_udp_router_with_matcher(matcher, TcpDialMode::DomainPlusPlus);
        let mut sniffers = UdpSnifferTable::new(Duration::from_millis(300), Arc::clone(&metrics));
        let mut submit = |payload: &[u8]| {
            let packet = sniff_test_packet(payload);
            let dst = packet.original_dst.unwrap();
            udp_sniff_reroute_decision(
                packet,
                &router,
                dst,
                route_result(2, 0),
                &mut sniffers,
                now,
                &mut Vec::new(),
                false,
            )
        };
        assert!(matches!(
            submit(SNI_INITIAL_FIRST),
            UdpSniffDecision::Pending
        ));
        for value in 0..11 {
            let mut payload = [0x40; 2048];
            payload[1] = value;
            assert!(matches!(submit(&payload), UdpSniffDecision::Pending));
        }
        let large = vec![0x40; 48 * 1024];
        let UdpSniffDecision::Ready(ready) = submit(&large) else {
            panic!("an incomplete ClientHello must leave the table at the retained byte limit");
        };
        assert_eq!(ready.requires_sni, requires_sni);
        assert!(ready.sniffed_domain.is_empty());
        assert_eq!(ready.packets.len(), 13);
        assert_eq!(ready.packets[0].payload.as_slice(), SNI_INITIAL_FIRST);
        for (value, packet) in (0..11).zip(&ready.packets[1..12]) {
            assert_eq!(packet.payload[1], value);
        }
        assert_eq!(ready.packets[12].payload.as_slice(), large);
        assert!(
            sniffers
                .take_expired(now + Duration::from_millis(300))
                .is_empty()
        );
    }
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["udpSniffResourceBudgetFallback"], 1);
    assert_eq!(snapshot["udpSniffResourceBudgetRejected"], 1);
    assert_eq!(snapshot["udpSniffTimeoutFallback"], 0);
    assert_eq!(snapshot["udpSniffTimeoutRejected"], 0);
}

#[test]
fn udp_sniff_capacity_preserves_existing_flows_and_reserves_required_slots() {
    let optional_router =
        test_udp_router_with_matcher(fallback_matcher("user:2", 0), TcpDialMode::DomainPlusPlus);
    let required_router = test_udp_router_with_matcher(
        domain_matcher("www.example.com", "block", 0),
        TcpDialMode::DomainPlusPlus,
    );
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let mut sniffers = UdpSnifferTable::new(Duration::from_secs(3), Arc::clone(&metrics));
    let optional_limit = UDP_PACKET_SNIFFER_MAX_ENTRIES - UDP_PACKET_SNIFFER_REQUIRED_RESERVE;
    let now = Instant::now();
    let mut reclaimed = Vec::new();
    let mut submit = |flow: usize, payload, required, time| {
        let mut packet = sniff_test_packet(payload);
        packet.peer.set_port(40_000 + u16::try_from(flow).unwrap());
        let dst = packet.original_dst.unwrap();
        udp_sniff_reroute_decision(
            packet,
            if required {
                &required_router
            } else {
                &optional_router
            },
            dst,
            route_result(2, 0),
            &mut sniffers,
            time,
            &mut reclaimed,
            false,
        )
    };
    for flow in 0..optional_limit {
        assert!(matches!(
            submit(flow, SNI_INITIAL_FIRST, false, now),
            UdpSniffDecision::Pending
        ));
    }
    let UdpSniffDecision::Ready(fallback) = submit(optional_limit, SNI_INITIAL_FIRST, false, now)
    else {
        panic!("optional sniffing at capacity must preserve the initial outbound");
    };
    assert_eq!(fallback.initial.outbound, 2);
    assert!(fallback.sniffed_domain.is_empty());
    assert_eq!(fallback.packets[0].payload.as_slice(), SNI_INITIAL_FIRST);
    for flow in optional_limit..UDP_PACKET_SNIFFER_MAX_ENTRIES {
        assert!(matches!(
            submit(flow, SNI_INITIAL_FIRST, true, now),
            UdpSniffDecision::Pending
        ));
    }
    assert!(matches!(
        submit(UDP_PACKET_SNIFFER_MAX_ENTRIES, SNI_INITIAL_FIRST, true, now),
        UdpSniffDecision::CapacityRejected
    ));
    assert!(matches!(
        submit(optional_limit, &[0x40; 9], true, now),
        UdpSniffDecision::Pending
    ));
    let UdpSniffDecision::Ready(ready) = submit(optional_limit, SNI_INITIAL_SECOND, true, now)
    else {
        panic!("an admitted flow must complete sniffing at capacity");
    };
    assert_eq!(ready.sniffed_domain, "www.example.com");
    assert_eq!(ready.packets.len(), 3);
    assert!(ready.requires_sni);
    assert!(matches!(
        required_router
            .select_from_routing_result_with_domain(
                ready.packets[0].peer,
                ready.packets[0].original_dst.unwrap(),
                ready.initial,
                &ready.sniffed_domain,
            )
            .unwrap(),
        ResidentUdpSelection::Block(_)
    ));
    assert!(matches!(
        submit(
            UDP_PACKET_SNIFFER_MAX_ENTRIES,
            SNI_INITIAL_FIRST,
            false,
            now + Duration::from_secs(3)
        ),
        UdpSniffDecision::Pending
    ));
    assert_eq!(reclaimed.len(), UDP_PACKET_SNIFFER_MAX_ENTRIES - 1);
    assert_eq!(
        reclaimed
            .iter()
            .filter(|(_, ready)| ready.requires_sni)
            .count(),
        UDP_PACKET_SNIFFER_REQUIRED_RESERVE - 1
    );
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["udpSniffCapacityFallback"], 1);
    assert_eq!(snapshot["udpSniffCapacityRejected"], 1);
    let later = sniff_test_packet(&[0x40; 9]);
    let original_dst = later.original_dst.unwrap();
    let UdpSniffDecision::Ready(retry) = udp_sniff_reroute_decision(
        later,
        &required_router,
        original_dst,
        route_result(2, 0),
        &mut sniffers,
        now + Duration::from_secs(3),
        &mut reclaimed,
        true,
    ) else {
        panic!("a short-header packet cannot complete SNI sniffing");
    };
    assert!(retry.requires_sni);
    assert!(retry.sniffed_domain.is_empty());
}

#[test]
fn udp_session_key_uses_dns_semantics_for_local_dns_destination() {
    let proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [1; 16],
        encryption: None,
    });
    let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000);
    let dns_dst = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53);
    let key = UdpSessionKey::new(&proxy, peer, dns_dst);
    let value = key.to_value();

    assert_eq!(value["packetSemantics"], UdpPacketSemantics::Dns.as_str());
    assert_eq!(value["originalDestination"], dns_dst.to_string());
    assert_eq!(
        value["sourceContract"]["wireIdentity"],
        "session-bound-fixed-target"
    );
    assert_eq!(
        value["sourceContract"]["multiTargetMode"],
        "rejected-not-admitted"
    );
    assert_eq!(
        value["sourceContract"]["compatibilityMode"],
        "strict-fixed-target"
    );
    assert_eq!(
        key.idle_timeout(RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX),
        RESIDENT_UDP_DNS_SESSION_IDLE_TIMEOUT
    );
}

#[test]
fn udp_session_key_accepts_precomputed_graph_identity_without_semantic_drift() {
    let proxy = test_udp_proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    });
    let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000);
    let original_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443);
    let identity = graph_identity_hash(&proxy);

    assert_eq!(
        UdpSessionKey::new(&proxy, peer, original_dst),
        UdpSessionKey::new_with_graph_identity_hash(&proxy, &identity, peer, original_dst,)
    );
}

#[test]
fn forced_dns_session_lanes_are_distinct_and_observable() {
    let proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [1; 16],
        encryption: None,
    });
    let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000);
    let dns_dst = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53);
    let first = UdpSessionKey::with_dispatch_lane(&proxy, peer, dns_dst, 1);
    let second = UdpSessionKey::with_dispatch_lane(&proxy, peer, dns_dst, 2);
    let lane_zero = UdpSessionKey::with_dispatch_lane(&proxy, peer, dns_dst, 0);
    let unsharded = UdpSessionKey::new(&proxy, peer, dns_dst);

    assert_ne!(first, second);
    assert_ne!(lane_zero, unsharded);
    assert_eq!(lane_zero.to_value()["dispatchLane"], 0);
    assert_eq!(first.to_value()["dispatchLane"], 1);
    assert_eq!(second.to_value()["dispatchLane"], 2);
    assert_ne!(
        first.to_value()["sessionHash"],
        second.to_value()["sessionHash"]
    );
}

#[test]
fn udp_session_key_separates_packet_semantics() {
    let peer = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 10).into(), 53000);
    let original_dst = SocketAddr::new(Ipv4Addr::new(8, 8, 8, 8).into(), 443);
    let vless = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [1; 16],
        encryption: None,
    });
    let socks = test_udp_proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    });
    assert_ne!(
        UdpSessionKey::new(&vless, peer, original_dst),
        UdpSessionKey::new(&socks, peer, original_dst)
    );
    assert_eq!(
        UdpSessionKey::new(&vless, peer, original_dst)
            .idle_timeout(RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX),
        RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX
    );
}

#[test]
fn udp_session_key_emits_display_and_redacted_identity() {
    let peer_ip = Ipv4Addr::new(192, 0, 2, 10);
    let original_dst_ip = Ipv4Addr::new(192, 0, 2, 53);
    let peer = ipv4_mapped_socket_addr(peer_ip, 53000);
    let original_dst = ipv4_mapped_socket_addr(original_dst_ip, 443);
    let peer_display = ipv4_socket_display(peer_ip, 53000);
    let original_dst_display = ipv4_socket_display(original_dst_ip, 443);
    let proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [1; 16],
        encryption: None,
    });
    let key = UdpSessionKey::new(&proxy, peer, original_dst);
    let value = key.to_value();

    assert_eq!(value["schemaVersion"], 1);
    assert_eq!(value["manager"], "resident-udp-session-manager");
    assert_eq!(value["graphId"], "resident-graph:redacted");
    assert_eq!(value["graphLinkHash"], "sha256:redacted");
    assert_eq!(value["redactedLinkSource"], "source:<redacted>");
    assert_eq!(value["peer"], peer_display);
    assert_eq!(value["originalDestination"], original_dst_display);
    assert_eq!(value["sourceDisplay"], peer_display);
    assert_eq!(value["destinationDisplay"], original_dst_display);
    assert_eq!(value["packetSemantics"], "udp-over-stream");
    assert_eq!(
        value["sourceContract"]["fixedTargetValidation"],
        "required-before-payload-consumption-or-forwarding"
    );
    assert!(
        value["graphIdentityHash"]
            .as_str()
            .is_some_and(|hash| hash.starts_with("sha256:") && hash.len() > "sha256:".len())
    );
    assert!(
        value["sessionHash"]
            .as_str()
            .is_some_and(|hash| hash.starts_with("sha256:") && hash.len() > "sha256:".len())
    );
    assert_eq!(
        value["sessionIdentity"]["sessionHash"],
        value["sessionHash"]
    );
}

#[test]
fn udp_would_block_classifier_uses_typed_io_errors() {
    assert!(
        UdpOriginalDstRecvError::Io(io::Error::from(io::ErrorKind::WouldBlock)).is_would_block()
    );
    assert!(
        !UdpOriginalDstRecvError::Io(io::Error::from(io::ErrorKind::PermissionDenied))
            .is_would_block()
    );
}

#[test]
fn udp_router_selects_proxy_from_routing_tuple_outbound() {
    let router = test_udp_router();
    let original_dst = SocketAddr::new(Ipv4Addr::new(142, 250, 72, 238).into(), 443);

    let selected_default = router
        .select_from_routing_result(original_dst, route_result(2, 0))
        .unwrap();
    let selected_sg = router
        .select_from_routing_result(original_dst, route_result(3, 0))
        .unwrap();

    assert_eq!(selected_proxy_group_name(selected_default), "proxy");
    assert_eq!(selected_proxy_group_name(selected_sg), "sg");
}

#[test]
fn udp_router_blocks_when_kernel_selected_block() {
    let router = test_udp_router();
    let original_dst = SocketAddr::new(Ipv4Addr::new(203, 0, 113, 10).into(), 443);
    let selection = router
        .select_from_routing_result(original_dst, route_result(OUTBOUND_BLOCK, 0))
        .unwrap();

    match selection {
        ResidentUdpSelection::Block(route) => {
            assert_eq!(route.initial_outbound, OUTBOUND_BLOCK);
            assert_eq!(route.final_outbound, OUTBOUND_BLOCK);
        }
        ResidentUdpSelection::Proxy(_) => panic!("block outbound must not select a proxy"),
        ResidentUdpSelection::Direct(_) => panic!("block outbound must not select direct"),
        ResidentUdpSelection::ResidentDns => {
            panic!("block outbound must not select resident DNS")
        }
    }
}

#[test]
fn udp_router_selects_direct_and_fails_closed_for_unresolved_control_plane_routing() {
    let router = test_udp_router();
    let original_dst = SocketAddr::new(Ipv4Addr::new(203, 0, 113, 10).into(), 443);

    let direct = router
        .select_from_routing_result(original_dst, route_result(OUTBOUND_DIRECT, 0x1234))
        .unwrap();
    match direct {
        ResidentUdpSelection::Direct(selection) => {
            assert_eq!(selection.route.final_outbound, OUTBOUND_DIRECT);
            assert_eq!(selection.route.final_mark, 0x1234);
        }
        ResidentUdpSelection::Proxy(_) => panic!("direct outbound must not select proxy"),
        ResidentUdpSelection::Block(_) => panic!("direct outbound must not select block"),
        ResidentUdpSelection::ResidentDns => panic!("direct outbound must not select DNS"),
    }

    let marked_router = test_udp_router_with_matcher_and_so_mark(
        fallback_matcher("user:2", 0),
        TcpDialMode::Ip,
        0x4567,
    );
    let direct = marked_router
        .select_from_routing_result(original_dst, route_result(OUTBOUND_DIRECT, 0))
        .unwrap();
    match direct {
        ResidentUdpSelection::Direct(selection) => {
            assert_eq!(selection.route.final_mark, 0x4567);
        }
        ResidentUdpSelection::Proxy(_) => panic!("direct outbound must not select proxy"),
        ResidentUdpSelection::Block(_) => panic!("direct outbound must not select block"),
        ResidentUdpSelection::ResidentDns => panic!("direct outbound must not select DNS"),
    }

    let direct = router
        .select_from_routing_result(original_dst, route_result(OUTBOUND_DIRECT, 0))
        .unwrap();
    match direct {
        ResidentUdpSelection::Direct(selection) => {
            assert_eq!(selection.route.final_mark, RESIDENT_CONTROL_PLANE_SO_MARK);
        }
        ResidentUdpSelection::Proxy(_) => panic!("direct outbound must not select proxy"),
        ResidentUdpSelection::Block(_) => panic!("direct outbound must not select block"),
        ResidentUdpSelection::ResidentDns => panic!("direct outbound must not select DNS"),
    }

    let control_plane = select_udp_route_err(
        &router,
        original_dst,
        route_result(OUTBOUND_CONTROL_PLANE_ROUTING, 0),
    );
    assert!(control_plane.contains("no UDP domain/SNI was available"));
}

#[test]
fn udp_router_reroutes_control_plane_with_sniffed_domain() {
    let router = test_udp_router_with_matcher(
        domain_matcher("video.example.com", "user:3", 0x3333),
        TcpDialMode::Ip,
    );
    let peer = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 10).into(), 53100);
    let original_dst = SocketAddr::new(Ipv4Addr::new(203, 0, 113, 10).into(), 443);
    let selection = router
        .select_from_routing_result_with_domain(
            peer,
            original_dst,
            route_result(OUTBOUND_CONTROL_PLANE_ROUTING, 0),
            "video.example.com",
        )
        .unwrap();

    match selection {
        ResidentUdpSelection::Proxy(selection) => {
            assert_eq!(selection.proxy.group_name, "sg");
            assert_eq!(selection.proxy.effective_socket_mark(), 0x3333);
        }
        ResidentUdpSelection::Block(_) => panic!("domain reroute must select proxy"),
        ResidentUdpSelection::Direct(_) => panic!("domain reroute must select proxy"),
        ResidentUdpSelection::ResidentDns => panic!("domain reroute must select proxy"),
    }
}

#[test]
fn udp_router_domain_plus_plus_reroutes_user_outbound_with_sniffed_domain() {
    let router = test_udp_router_with_matcher(
        domain_matcher("video.example.com", "user:3", 0),
        TcpDialMode::DomainPlusPlus,
    );
    let peer = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 10).into(), 53100);
    let original_dst = SocketAddr::new(Ipv4Addr::new(203, 0, 113, 10).into(), 443);
    let selection = router
        .select_from_routing_result_with_domain(
            peer,
            original_dst,
            route_result(2, 0),
            "video.example.com",
        )
        .unwrap();

    match selection {
        ResidentUdpSelection::Proxy(selection) => {
            assert_eq!(selection.proxy.group_name, "sg");
            let key = UdpSessionKey::new(&selection.proxy, peer, original_dst);
            assert_eq!(key.original_destination(), original_dst);
        }
        ResidentUdpSelection::Block(_) => panic!("domain++ reroute must select proxy"),
        ResidentUdpSelection::Direct(_) => panic!("domain++ reroute must select proxy"),
        ResidentUdpSelection::ResidentDns => panic!("domain++ reroute must select proxy"),
    }
}

#[test]
fn udp_router_overrides_proxy_mark_from_routing_result() {
    let router = test_udp_router();
    let original_dst = SocketAddr::new(Ipv4Addr::new(142, 250, 72, 238).into(), 443);
    let selection = router
        .select_from_routing_result(original_dst, route_result(3, 0x1234_5678))
        .unwrap();

    match selection {
        ResidentUdpSelection::Proxy(selection) => {
            assert_eq!(selection.proxy.group_name, "sg");
            assert_eq!(selection.proxy.effective_socket_mark(), 0x1234_5678);
        }
        ResidentUdpSelection::Block(_) => panic!("route mark override must keep proxy route"),
        ResidentUdpSelection::Direct(_) => panic!("route mark override must keep proxy route"),
        ResidentUdpSelection::ResidentDns => {
            panic!("route mark override must keep proxy route")
        }
    }
}

#[test]
fn udp_router_keeps_dns_packets_on_resident_dns_path() {
    let router = test_udp_router();
    let dns_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 53);
    let selection = router
        .select_from_routing_result(dns_dst, route_result(OUTBOUND_BLOCK, 0))
        .unwrap();

    match selection {
        ResidentUdpSelection::ResidentDns => {}
        ResidentUdpSelection::Proxy(_) => panic!("non-must DNS must not select proxy"),
        ResidentUdpSelection::Direct(_) => panic!("non-must DNS must not select direct"),
        ResidentUdpSelection::Block(_) => panic!("non-must DNS must use resident DNS"),
    }
}

#[test]
fn udp_router_uses_destination_ip_family_for_proxy_group() {
    let router = test_udp_router_with_udp_family_latency_group();
    let v4_udp_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 443);
    let v6_udp_dst = SocketAddr::new(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 53).into(), 443);

    let v4_selection = router
        .select_from_routing_result(v4_udp_dst, route_result(2, 0))
        .unwrap();
    assert_eq!(selected_proxy_node_tag(v4_selection), "node_a");

    let v6_selection = router
        .select_from_routing_result(v6_udp_dst, route_result(2, 0))
        .unwrap();
    assert_eq!(selected_proxy_node_tag(v6_selection), "node_b");
}

#[test]
fn udp_router_prefers_data_udp_health_for_client_udp() {
    let router = test_udp_router_with_data_udp_health_group();
    let udp_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 443);
    let selection = router
        .select_from_routing_result(udp_dst, route_result(2, 0))
        .unwrap();

    match selection {
        ResidentUdpSelection::Proxy(selection) => {
            assert_eq!(selection.proxy.node_tag, "node_b");
            assert_eq!(selection.selected_network_type, NetworkType::DATA_UDP4);
        }
        ResidentUdpSelection::Block(_) => panic!("client UDP must not select block"),
        ResidentUdpSelection::Direct(_) => panic!("client UDP must not select direct"),
        ResidentUdpSelection::ResidentDns => panic!("client UDP must not select resident DNS"),
    }
}

#[test]
fn udp_dns_fast_path_applies_to_all_dns() {
    let router = test_udp_router();
    let dns_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 53);
    let normal_dns = router
        .select_from_routing_result(dns_dst, route_result(OUTBOUND_BLOCK, 0))
        .unwrap();
    match normal_dns {
        ResidentUdpSelection::ResidentDns => {
            assert!(resident_udp_dns_fast_path_applies(dns_dst));
        }
        ResidentUdpSelection::Block(_) => panic!("non-must DNS should use resident DNS"),
        ResidentUdpSelection::Proxy(_) => panic!("non-must DNS should use resident DNS"),
        ResidentUdpSelection::Direct(_) => panic!("non-must DNS should use resident DNS"),
    }

    let must_dns = router
        .select_from_routing_result(dns_dst, route_result_must(3, 0, 1))
        .unwrap();
    match must_dns {
        ResidentUdpSelection::Proxy(selection) => {
            assert!(resident_udp_dns_fast_path_applies(dns_dst));
            assert!(selection.force_proxy_packet);
        }
        ResidentUdpSelection::Block(_) => panic!("must DNS proxy route should select proxy"),
        ResidentUdpSelection::Direct(_) => panic!("must DNS proxy route should select proxy"),
        ResidentUdpSelection::ResidentDns => {
            panic!("must DNS proxy route should select proxy")
        }
    }

    let non_dns_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 443);
    let non_dns = router
        .select_from_routing_result(non_dns_dst, route_result(3, 0))
        .unwrap();
    match non_dns {
        ResidentUdpSelection::Proxy(selection) => {
            assert!(!resident_udp_dns_fast_path_applies(non_dns_dst));
            assert!(!selection.force_proxy_packet);
        }
        ResidentUdpSelection::Block(_) => panic!("non-DNS proxy route should select proxy"),
        ResidentUdpSelection::Direct(_) => panic!("non-DNS proxy route should select proxy"),
        ResidentUdpSelection::ResidentDns => {
            panic!("non-DNS proxy route should select proxy")
        }
    }
}

#[test]
fn udp_dns_fast_path_route_event_keeps_proxy_fields_without_packet_session() {
    let peer = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 53100);
    let original_dst = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 53);
    let proxy = test_udp_proxy_with_group("sg", 0x1234);
    let route = ResidentUdpRouteSelection {
        initial_outbound: 2,
        final_outbound: 3,
        final_mark: proxy.mark,
        userspace_route_executed: false,
        userspace_route_must: false,
    };

    let event = udp_route_chosen_event_without_packet_session(
        peer,
        original_dst,
        &route,
        &proxy,
        "",
        0,
        UDP_ROUTE_REASON_DNS_FAST_PATH,
    );

    assert_eq!(event["event"], UDP_ROUTE_CHOSEN_EVENT);
    assert_eq!(event["outbound_kind"], UDP_ROUTE_KIND_PROXY);
    assert_eq!(event["network"], resident_udp_network_name(original_dst));
    assert_eq!(event["proxy_group"], proxy.group_name);
    assert_eq!(event["group_policy"], proxy.group_policy);
    assert_eq!(event["node_tag"], proxy.node_tag);
    assert_eq!(event["task_queued"], false);
    assert_eq!(event["reason"], UDP_ROUTE_REASON_DNS_FAST_PATH);
    assert!(event.get("packetSession").is_none());
}

#[test]
fn udp_router_keeps_must_dns_proxy_route_for_reusable_session_lanes() {
    let router = test_udp_router();
    let dns_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 53).into(), 53);
    let block = router
        .select_from_routing_result(dns_dst, route_result_must(OUTBOUND_BLOCK, 0, 1))
        .unwrap();
    match block {
        ResidentUdpSelection::Block(route) => {
            assert_eq!(route.initial_outbound, OUTBOUND_BLOCK);
            assert_eq!(route.final_outbound, OUTBOUND_BLOCK);
        }
        ResidentUdpSelection::Proxy(_) => panic!("must block DNS must not use resident DNS"),
        ResidentUdpSelection::Direct(_) => panic!("must block DNS must not use resident DNS"),
        ResidentUdpSelection::ResidentDns => {
            panic!("must block DNS must not use resident DNS")
        }
    }

    let proxy = router
        .select_from_routing_result(dns_dst, route_result_must(3, 0, 1))
        .unwrap();
    match proxy {
        ResidentUdpSelection::Proxy(selection) => {
            assert_eq!(selection.proxy.group_name, "sg");
            assert!(selection.force_proxy_packet);
            assert!(resident_udp_dns_fast_path_applies(dns_dst));
        }
        ResidentUdpSelection::Block(_) => panic!("user outbound DNS must select proxy"),
        ResidentUdpSelection::Direct(_) => panic!("user outbound DNS must select proxy"),
        ResidentUdpSelection::ResidentDns => {
            panic!("user outbound DNS must select proxy")
        }
    }
}

#[test]
fn udp_route_chosen_event_exposes_route_and_session_fields() {
    let peer = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 10).into(), 53100);
    let original_dst = SocketAddr::new(Ipv4Addr::new(203, 0, 113, 10).into(), 443);
    let proxy = test_udp_proxy_with_group("sg", 0x1234);
    let route = ResidentUdpRouteSelection {
        initial_outbound: 2,
        final_outbound: 3,
        final_mark: proxy.mark,
        userspace_route_executed: true,
        userspace_route_must: true,
    };

    let event = udp_route_chosen_event(
        peer,
        original_dst,
        &route,
        Some(&proxy),
        None,
        "video.example.com",
        46,
        true,
        "queued packet for resident UDP session",
    );

    assert_eq!(event["event"], "udp_route_chosen");
    assert_eq!(event["outbound_kind"], UDP_ROUTE_KIND_PROXY);
    assert_eq!(event["peer"], peer.to_string());
    assert_eq!(event["original_dst"], original_dst.to_string());
    assert_eq!(event["direct_target"], original_dst.to_string());
    assert_eq!(event["initial_outbound"], 2);
    assert_eq!(event["final_outbound"], 3);
    assert_eq!(event["final_mark"], proxy.mark);
    assert_eq!(event["userspace_route_executed"], true);
    assert_eq!(event["userspace_route_must"], true);
    assert_eq!(event["sniffed_domain"], "video.example.com");
    assert_eq!(event["network"], resident_udp_network_name(original_dst));
    assert_eq!(event["outbound"], proxy.group_name);
    assert_eq!(event["proxy_group"], proxy.group_name);
    assert_eq!(event["group_policy"], proxy.group_policy);
    assert_eq!(event["node_tag"], proxy.node_tag);
    assert_eq!(event["handler"], resident_udp_proxy_handler_name(&proxy));
    assert_eq!(event["task_queued"], true);
    assert_eq!(event["reason"], UDP_ROUTE_REASON_QUEUED);
    assert_eq!(event["dscp"], 46);
    assert_eq!(
        event["packetSession"]["manager"],
        "resident-udp-session-manager"
    );
    assert_eq!(event["packetSession"]["outbound"], proxy.group_name);
    assert_eq!(
        event["packetSession"]["packetSemantics"],
        UdpPacketSemantics::UdpAssociate.as_str()
    );

    let block = ResidentUdpRouteSelection {
        initial_outbound: OUTBOUND_BLOCK,
        final_outbound: OUTBOUND_BLOCK,
        final_mark: 0,
        userspace_route_executed: false,
        userspace_route_must: false,
    };
    let event = udp_route_chosen_event(
        peer,
        original_dst,
        &block,
        None,
        None,
        "",
        0,
        false,
        UDP_ROUTE_REASON_BLOCK,
    );
    assert_eq!(event["outbound_kind"], UDP_ROUTE_KIND_BLOCK);
    assert_eq!(event["outbound"], UDP_ROUTE_KIND_BLOCK);
    assert_eq!(event["task_queued"], false);
    assert!(event.get("packetSession").is_none());

    let v6_peer = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 53100);
    let v6_original_dst = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 443);
    let event = udp_route_chosen_event(
        v6_peer,
        v6_original_dst,
        &route,
        Some(&proxy),
        None,
        "video.example.com",
        46,
        true,
        UDP_ROUTE_REASON_QUEUED,
    );
    assert_eq!(event["network"], resident_udp_network_name(v6_original_dst));
    assert_ne!(event["network"], resident_udp_network_name(original_dst));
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
                    Ok(()) => return,
                    Err(recheck) => recheck,
                }
            }
            None => (packet, false),
        };
        self.bind_packet(requires_sni, packet, now, active, pins, file, lock);
    }
}
