use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_tuic_generations_drain_independently() {
    let server = TuicTestServer::start().await;
    let first_generation = 7_103;
    let second_generation = 7_104;
    let first_stop = ResidentStopSignal::shared();
    let second_stop = ResidentStopSignal::shared();
    let (first_registry, first_thread) = start_tuic_owner_registry(
        first_generation,
        Arc::clone(&first_stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();
    let (second_registry, second_thread) = start_tuic_owner_registry(
        second_generation,
        Arc::clone(&second_stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();
    let first = first_registry
        .acquire(
            tuic_proxy(server.addr, first_generation),
            QuicEndpointCallerClass::TcpData,
            tuic_owner_deadline(),
        )
        .await
        .unwrap();
    let second = second_registry
        .acquire(
            tuic_proxy(server.addr, second_generation),
            QuicEndpointCallerClass::TcpData,
            tuic_owner_deadline(),
        )
        .await
        .unwrap();
    assert_ne!(
        first.connection().stable_id(),
        second.connection().stable_id()
    );
    drop(first);
    assert!(
        stop_tuic_owner_registry(first_stop, first_thread).await
            < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_tuic_owner_resources_released(&first_registry, first_generation);
    assert_eq!(second_registry.metrics_snapshot()["activeOwners"], 1);
    assert_eq!(open_tuic_echo_stream(&second, *b"live").await, *b"live");
    drop(second);
    assert!(
        stop_tuic_owner_registry(second_stop, second_thread).await
            < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_tuic_owner_resources_released(&second_registry, second_generation);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn five_tuic_owner_reload_cycles_return_all_resources_to_zero() {
    let server = TuicTestServer::start().await;
    let first_generation = 7_105;

    for offset in 0..5 {
        let generation = first_generation + offset;
        let stop = ResidentStopSignal::shared();
        let (registry, owner_thread) = start_tuic_owner_registry(
            generation,
            Arc::clone(&stop),
            RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
        )
        .unwrap();
        let lease = registry
            .acquire(
                tuic_proxy(server.addr, generation),
                QuicEndpointCallerClass::BackgroundHealth,
                tuic_owner_deadline(),
            )
            .await
            .unwrap();
        assert_eq!(open_tuic_echo_stream(&lease, *b"pass").await, *b"pass");
        drop(lease);
        assert!(
            stop_tuic_owner_registry(stop, owner_thread).await
                < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
        );
        assert_tuic_owner_resources_released(&registry, generation);
    }
    assert_eq!(
        server.observation.authentications.load(Ordering::Relaxed),
        5
    );
    assert_eq!(server.observation.connections.load(Ordering::Relaxed), 5);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_tuic_waiter_does_not_cancel_a_shared_no_response_build() {
    let blackhole = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let generation = 7_110;
    let proxy = tuic_proxy(blackhole.local_addr().unwrap(), generation);
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_tuic_owner_registry(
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

    let observer_registry = registry.clone();
    let observer = tokio::spawn(async move {
        observer_registry
            .acquire(
                proxy,
                QuicEndpointCallerClass::ManagedDns,
                dae_runtime_control::AbsoluteDeadline::from_now(
                    Instant::now(),
                    Duration::from_secs(1),
                ),
            )
            .await
    });
    time::sleep(Duration::from_millis(20)).await;
    elected.abort();
    match elected.await {
        Err(error) => assert!(error.is_cancelled()),
        Ok(_) => panic!("the elected TUIC acquisition waiter must be cancelled"),
    }
    let observer_error = observer
        .await
        .unwrap()
        .err()
        .expect("the no-response transport must fail by the elected absolute deadline");
    assert!(
        observer_error.contains("construction failed")
            || observer_error.contains("deadline")
            || observer_error.contains("cancel")
    );
    assert_eq!(registry.metrics_snapshot()["cumulativeBuilds"], 1);
    wait_until(|| registry.metrics_snapshot()["cumulativeBuildFailures"] == 1).await;
    assert_eq!(registry.metrics_snapshot()["cumulativeBuildFailures"], 1);
    assert!(
        stop_tuic_owner_registry(stop, owner_thread).await < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_tuic_owner_resources_released(&registry, generation);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_tuic_no_response_waiters_share_one_physical_attempt() {
    let blackhole = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let generation = 7_111;
    let proxy = tuic_proxy(blackhole.local_addr().unwrap(), generation);
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_tuic_owner_registry(
        generation,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();
    let waiter_count = 8;
    let barrier = Arc::new(tokio::sync::Barrier::new(waiter_count + 1));
    let mut waiters = Vec::with_capacity(waiter_count);
    for _ in 0..waiter_count {
        let registry = registry.clone();
        let proxy = proxy.clone();
        let barrier = Arc::clone(&barrier);
        waiters.push(tokio::spawn(async move {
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
    for waiter in waiters {
        assert!(waiter.await.unwrap().is_err());
    }
    assert_eq!(registry.metrics_snapshot()["cumulativeBuilds"], 1);
    wait_until(|| registry.metrics_snapshot()["cumulativeBuildFailures"] == 1).await;
    assert_eq!(registry.metrics_snapshot()["cumulativeBuildFailures"], 1);

    assert!(
        stop_tuic_owner_registry(stop, owner_thread).await < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_tuic_owner_resources_released(&registry, generation);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn low_memory_tuic_owner_budget_rejects_excess_nodes_before_endpoint_creation() {
    let resources =
        TuicOwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory)
            .with_owner_limit(1);
    let owner_limit = resources.owner_limit();
    let node_count = owner_limit + 2;
    let generation = 7_112;
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) =
        super::super::tuic_owner::start_tuic_owner_registry_with_resources(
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
        proxies.push(tuic_proxy(socket.local_addr().unwrap(), generation));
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
        let error = attempt
            .await
            .unwrap()
            .err()
            .expect("no-response and owner-budget attempts must fail");
        if error.contains("owner budget is full") {
            budget_rejections += 1;
        }
    }
    assert_eq!(budget_rejections, node_count - owner_limit);
    let owner = registry.metrics_snapshot();
    assert_eq!(
        owner["ownerLimitRejections"],
        (node_count - owner_limit) as u64
    );
    let endpoint = quic_endpoint_metrics_snapshot(generation);
    assert_eq!(endpoint["cumulativeCreations"], owner_limit as u64);
    drop(blackholes);

    assert!(
        stop_tuic_owner_registry(stop, owner_thread).await < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_tuic_owner_resources_released(&registry, generation);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tuic_stop_releases_stalled_handshake_on_shared_executor() {
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let generation = 91901;
    let proxy = tuic_proxy(blackhole.local_addr().unwrap(), generation);
    let stop = ResidentStopSignal::shared();
    let (registry, owner) = dae_resident_transport::start_tuic_owner_registry_on(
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
