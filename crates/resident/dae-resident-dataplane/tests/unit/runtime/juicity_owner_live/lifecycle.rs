use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_juicity_generations_and_five_reload_cycles_drain_independently() {
    let server = JuicityTestServer::start().await;
    let first_generation = 8_110;
    let second_generation = 8_111;
    let first_stop = ResidentStopSignal::shared();
    let second_stop = ResidentStopSignal::shared();
    let (first_registry, first_thread) = start_juicity_owner_registry(
        first_generation,
        Arc::clone(&first_stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();
    let (second_registry, second_thread) = start_juicity_owner_registry(
        second_generation,
        Arc::clone(&second_stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();
    let first = first_registry
        .acquire(
            juicity_proxy(server.addr, first_generation),
            QuicEndpointCallerClass::TcpData,
            juicity_owner_deadline(),
        )
        .await
        .unwrap();
    let second = second_registry
        .acquire(
            juicity_proxy(server.addr, second_generation),
            QuicEndpointCallerClass::TcpData,
            juicity_owner_deadline(),
        )
        .await
        .unwrap();
    assert_ne!(first.connection_stable_id(), second.connection_stable_id());
    drop(first);
    assert!(
        stop_juicity_owner_registry(first_stop, first_thread).await
            < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_juicity_owner_resources_released(&first_registry, first_generation);
    assert_eq!(open_juicity_echo_stream(&second, *b"live").await, *b"live");
    drop(second);
    assert!(
        stop_juicity_owner_registry(second_stop, second_thread).await
            < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_juicity_owner_resources_released(&second_registry, second_generation);

    for offset in 0..5 {
        let generation = 8_120 + offset;
        let stop = ResidentStopSignal::shared();
        let (registry, owner_thread) = start_juicity_owner_registry(
            generation,
            Arc::clone(&stop),
            RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
        )
        .unwrap();
        let lease = registry
            .acquire(
                juicity_proxy(server.addr, generation),
                QuicEndpointCallerClass::BackgroundHealth,
                juicity_owner_deadline(),
            )
            .await
            .unwrap();
        assert_eq!(open_juicity_echo_stream(&lease, *b"pass").await, *b"pass");
        drop(lease);
        assert!(
            stop_juicity_owner_registry(stop, owner_thread).await
                < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
        );
        assert_juicity_owner_resources_released(&registry, generation);
    }
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_and_simultaneous_juicity_waiters_share_one_no_response_attempt() {
    let blackhole = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let generation = 8_130;
    let proxy = juicity_proxy(blackhole.local_addr().unwrap(), generation);
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_juicity_owner_registry(
        generation,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();

    let elected_registry = registry.clone();
    let elected_proxy = proxy.clone();
    let elected = tokio::spawn(async move {
        elected_registry
            .acquire(
                elected_proxy,
                QuicEndpointCallerClass::BackgroundHealth,
                dae_runtime_control::AbsoluteDeadline::from_now(
                    Instant::now(),
                    Duration::from_millis(400),
                ),
            )
            .await
    });
    wait_until(|| registry.metrics_snapshot()["cumulativeBuilds"] == 1).await;

    let barrier = Arc::new(tokio::sync::Barrier::new(8));
    let mut observers = Vec::new();
    for _ in 0..7 {
        let registry = registry.clone();
        let proxy = proxy.clone();
        let barrier = Arc::clone(&barrier);
        observers.push(tokio::spawn(async move {
            barrier.wait().await;
            registry
                .acquire(
                    proxy,
                    QuicEndpointCallerClass::ManagedDns,
                    dae_runtime_control::AbsoluteDeadline::from_now(
                        Instant::now(),
                        Duration::from_secs(1),
                    ),
                )
                .await
        }));
    }
    barrier.wait().await;
    elected.abort();
    match elected.await {
        Err(error) => assert!(error.is_cancelled()),
        Ok(_) => panic!("the elected Juicity waiter must be cancelled"),
    }
    for observer in observers {
        assert!(observer.await.unwrap().is_err());
    }
    assert_eq!(registry.metrics_snapshot()["cumulativeBuilds"], 1);
    wait_until(|| registry.metrics_snapshot()["cumulativeBuildFailures"] == 1).await;
    assert_eq!(registry.metrics_snapshot()["activeWaiters"], 0);

    assert!(
        stop_juicity_owner_registry(stop, owner_thread).await
            < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_juicity_owner_resources_released(&registry, generation);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn low_memory_juicity_owner_budget_rejects_excess_nodes_before_endpoint_creation() {
    let resources =
        JuicityOwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory)
            .with_owner_limit(1);
    let owner_limit = resources.owner_limit();
    let node_count = owner_limit + 2;
    let generation = 8_131;
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) =
        super::super::juicity_owner::start_juicity_owner_registry_with_resources(
            generation,
            Arc::clone(&stop),
            RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
            resources,
        )
        .unwrap();
    let mut blackholes = Vec::with_capacity(node_count);
    let mut proxies = Vec::with_capacity(node_count);
    for _ in 0..node_count {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        proxies.push(juicity_proxy(socket.local_addr().unwrap(), generation));
        blackholes.push(socket);
    }
    let barrier = Arc::new(tokio::sync::Barrier::new(node_count + 1));
    let mut attempts = Vec::with_capacity(node_count);
    for proxy in proxies {
        let registry = registry.clone();
        let barrier = Arc::clone(&barrier);
        attempts.push(tokio::spawn(async move {
            barrier.wait().await;
            registry
                .acquire(
                    proxy,
                    QuicEndpointCallerClass::BackgroundHealth,
                    dae_runtime_control::AbsoluteDeadline::from_now(
                        Instant::now(),
                        Duration::from_millis(350),
                    ),
                )
                .await
        }));
    }
    barrier.wait().await;
    let mut budget_rejections = 0;
    for attempt in attempts {
        let error = match attempt.await.unwrap() {
            Ok(_) => panic!("no-response and owner-budget attempts must fail"),
            Err(error) => error,
        };
        if error.contains("owner budget is full") {
            budget_rejections += 1;
        }
    }
    assert_eq!(budget_rejections, node_count - owner_limit);
    assert_eq!(
        registry.metrics_snapshot()["ownerLimitRejections"],
        (node_count - owner_limit) as u64
    );
    assert_eq!(
        quic_endpoint_metrics_snapshot(generation)["cumulativeCreations"],
        owner_limit as u64
    );
    drop(blackholes);

    assert!(
        stop_juicity_owner_registry(stop, owner_thread).await
            < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_juicity_owner_resources_released(&registry, generation);
}

#[test]
fn juicity_stream_packet_wire_fixture_has_one_initial_header_and_per_packet_metadata() {
    let first = seal_stream_packet_frame(TEST_UDP_TARGET, b"first").unwrap();
    let second = seal_stream_packet_frame(TEST_UDP_TARGET, b"second").unwrap();
    let initial =
        super::super::udp::build_juicity_stream_packet_request(TEST_UDP_TARGET, &first.encoded)
            .unwrap();
    assert_eq!(initial[0], 3);
    assert!(initial.ends_with(&first.encoded));
    assert!(!second.encoded.starts_with(&[3, 1]));
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn juicity_stop_releases_stalled_handshake_on_shared_executor() {
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let generation = 91902;
    let proxy = juicity_proxy(blackhole.local_addr().unwrap(), generation);
    let stop = ResidentStopSignal::shared();
    let (registry, owner) = dae_resident_transport::start_juicity_owner_registry_on(
        &tokio::runtime::Handle::current(),
        generation,
        Arc::clone(&stop),
    );
    let acquiring = registry.clone();
    let acquire = tokio::spawn(async move {
        acquiring
            .acquire(
                proxy,
                QuicEndpointCallerClass::BackgroundHealth,
                dae_runtime_control::AbsoluteDeadline::from_now(
                    Instant::now(),
                    Duration::from_secs(30),
                ),
            )
            .await
    });
    tokio::time::timeout(
        Duration::from_secs(2),
        blackhole.recv_from(&mut [0_u8; 2048]),
    )
    .await
    .unwrap()
    .unwrap();
    let started = Instant::now();
    stop.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_millis(500), owner)
        .await
        .expect("owner stop must not wait for the handshake deadline")
        .unwrap();
    assert!(acquire.await.unwrap().is_err());
    tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let endpoint = quic_endpoint_metrics_snapshot(generation);
            if endpoint["liveStates"]["total"] == 0
                && endpoint["endpointDriverTasks"]["live"] == 0
                && endpoint["chargedBytes"]["total"] == 0
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stopped build retained its endpoint on the shared executor");
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(registry.metrics_snapshot()["shutdownTimedOut"], false);
}
