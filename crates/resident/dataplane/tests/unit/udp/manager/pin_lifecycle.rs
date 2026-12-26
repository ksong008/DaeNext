use super::*;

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
}

#[tokio::test]
async fn retired_udp_routes_need_a_live_owner_and_dns_always_rebinds() {
    let mut fixture = crate::generation_tests::Fixture::new();
    let generation = fixture.next();
    fixture
        .coordinator
        .publish(generation.token(), generation.clone());
    let registry = GenerationRegistry::new(
        fixture.coordinator.clone(),
        fixture.owner.event_file(),
        fixture.owner.event_lock(),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(ResidentUdpSessionAdmission::new(None)),
        Arc::default(),
    );
    let runtime = registry.attach(&generation).unwrap();
    let key = UdpGenerationPinKey {
        peer: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000),
        original_dst: SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443),
    };
    let now = Instant::now();
    let mut pin = UdpGenerationPin {
        requires_sni: false,
        recheck_quic: false,
        generation: generation.id.get(),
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
    };
    assert!(pin.can_reuse_retired_owner(&runtime));
    let route = pin.route.replace(ResidentUdpPinnedRoute::ResidentDns);
    assert!(!pin.can_reuse_retired_owner(&runtime));
    pin.route = route;
    generation.drain_control.request_force_stop();
    assert!(!pin.can_reuse_retired_owner(&runtime));
    let active = fixture.next();
    let slot = ActiveGenerationSlot::new(active);
    let mut pins = UdpGenerationPins::default();
    let missing = UdpGenerationPinKey {
        peer: "127.0.0.1:53001".parse().unwrap(),
        ..key
    };
    let mut orphan = pin.clone();
    orphan.generation = u64::MAX;
    pins.insert(missing, orphan);
    pins.insert(key, pin);
    let mut generations = HashMap::from([(generation.id.get(), runtime)]);
    let mut shutdowns = JoinSet::new();
    retire_idle_udp_generations(
        &slot,
        &mut pins,
        &mut generations,
        |runtime| {
            shutdowns.spawn(runtime.shutdown());
        },
        &fixture.owner.event_file(),
        &fixture.owner.event_lock(),
    );
    assert!(pins.as_map().is_empty());
    assert!(generations.is_empty());
    assert_eq!(
        shutdowns.join_next().await.unwrap().unwrap()["status"],
        "pass"
    );
    for owner in registry.take_all().into_values() {
        assert_eq!(owner.shutdown().await.into_report()["status"], "pass");
    }
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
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
    assert!(retired_udp_pin_is_required(true, true, false));
    assert!(retired_udp_pin_is_required(false, false, false));
    assert!(retired_udp_pin_is_required(false, true, true));
    assert!(!retired_udp_pin_is_required(false, true, false));
}

#[tokio::test]
async fn shared_reply_and_dns_owner_outlives_the_last_shard_and_rejects_stale_attach() {
    let mut fixture = crate::generation_tests::Fixture::new();
    let generation = fixture.next();
    fixture
        .coordinator
        .publish(generation.token(), generation.clone());
    let registry = GenerationRegistry::new(
        fixture.coordinator.clone(),
        fixture.owner.event_file(),
        fixture.owner.event_lock(),
        Arc::default(),
        Arc::new(ResidentUdpSessionAdmission::new(None)),
        Arc::default(),
    );
    let first = registry.attach(&generation).unwrap();
    let second = registry.attach(&generation).unwrap();
    let next = fixture.next();
    fixture.coordinator.publish(next.token(), next.clone());
    assert!(registry.attach(&generation).is_none());
    let mut shutdowns = JoinSet::new();
    let mut components = JoinSet::new();
    assert_eq!(first.shutdown().await["status"], "pass");
    registry.collect(&mut shutdowns, &mut components);
    assert!(shutdowns.is_empty());
    assert!(components.is_empty());
    assert_eq!(second.shutdown().await["status"], "pass");
    registry.collect(&mut shutdowns, &mut components);
    assert_eq!(shutdowns.len(), 1);
    let report = shutdowns.join_next().await.unwrap().unwrap().into_report();
    assert_eq!(report["status"], "pass");
    assert_eq!(report["sessionShards"]["joined"], 2);
    assert!(registry.take_all().is_empty());
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
}
