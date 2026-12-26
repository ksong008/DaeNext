use super::*;

#[tokio::test]
async fn udp_sniff_manager_applies_domain_block_after_short_or_crypto_less_first_packet() {
    let mut fixture = crate::generation_tests::Fixture::new();
    let generation = fixture.next();
    let generation_id = generation.id.get();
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
    let mut router = test_udp_router_with_matcher(
        domain_matcher("www.example.com", "block", 0),
        TcpDialMode::DomainPlusPlus,
    );
    router.test_routing_result = Some(route_result(2, 0));
    runtime.router = Some(Arc::new(router));
    runtime.sniffers = UdpSnifferTable::new(
        Duration::from_secs(1),
        Arc::clone(&generation.physical.metrics),
    );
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
    for owner in registry.take_all().into_values() {
        assert_eq!(owner.shutdown().await.into_report()["status"], "pass");
    }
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
    let timeout = Duration::from_millis(100);
    runtime.sniffers = UdpSnifferTable::new(timeout, Arc::clone(&generation.physical.metrics));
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
        let queued = generation.physical.metrics.snapshot()["udpSessionDispatchQueued"]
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
            generation.physical.metrics.snapshot()["udpSessionDispatchQueued"],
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
            generation.physical.metrics.snapshot()["udpSessionDispatchQueued"],
            queued + if requires_sni { 0 } else { 2 }
        );
    }

    let metrics = generation.physical.metrics.snapshot();
    assert_eq!(metrics["udpSniffTimeoutFallback"], 1);
    assert_eq!(metrics["udpSniffTimeoutRejected"], 1);
    assert_eq!(runtime.shutdown().await["status"], "pass");
    for owner in registry.take_all().into_values() {
        assert_eq!(owner.shutdown().await.into_report()["status"], "pass");
    }
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
}

#[tokio::test]
async fn udp_sniff_recognizes_real_quinn_retry_initial_on_the_same_tuple() {
    use ::protocols::shared_transport::test_support::{
        boring_quic_client_endpoint, boring_quic_server_config, boring_quic_server_endpoint,
        self_signed_tls_identity,
    };
    use ::quic::boring_quic::{BoringQuicClientPolicy, build_boring_quic_client_config};
    use ::sniffing::QuicInitialSni;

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
            Ok(_) | Err(::sniffing::SniffingError::NeedMore)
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
    use ::protocols::shared_transport::test_support::boring_quic_client_endpoint;
    use ::quic::boring_quic::{BoringQuicClientPolicy, build_boring_quic_client_config};
    use ::sniffing::{QuicInitialSni, SniffingError};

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
        runtime.sniffers = UdpSnifferTable::new(wait, Arc::clone(&generation.physical.metrics));
        let mut pins = UdpGenerationPins::default();
        let key = UdpGenerationPinKey {
            peer,
            original_dst: destination,
        };
        let now = Instant::now();
        let queued = generation.physical.metrics.snapshot()["udpSessionDispatchQueued"]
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
            generation.physical.metrics.snapshot()["udpSessionDispatchQueued"],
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
                generation.physical.metrics.snapshot()["udpSessionDispatchQueued"],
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
                generation.physical.metrics.snapshot()["udpSessionDispatchQueued"],
                queued + 1 + new_flight.len() as u64
            );
        }
    }
    assert_eq!(runtime.shutdown().await["status"], "pass");
    for owner in registry.take_all().into_values() {
        assert_eq!(owner.shutdown().await.into_report()["status"], "pass");
    }
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
}
