use super::*;

#[tokio::test]
async fn udp_sniff_expiry_dispatches_without_a_followup_packet() {
    let mut fixture = crate::generation_tests::Fixture::new();
    let generation = fixture.next();
    let event_file = fixture.owner.event_file();
    let event_lock = fixture.owner.event_lock();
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
    let mut runtime = registry.attach(&generation).unwrap();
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
            Arc::clone(&generation.physical.metrics),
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
    assert_eq!(
        generation.physical.metrics.snapshot()["udpSessionDispatchQueued"],
        3
    );
    assert_eq!(runtime.shutdown().await["status"], "pass");
    for owner in registry.take_all().into_values() {
        assert_eq!(owner.shutdown().await.into_report()["status"], "pass");
    }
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
