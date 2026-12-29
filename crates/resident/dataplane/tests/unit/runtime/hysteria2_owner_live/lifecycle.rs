use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_generations_drain_independently_across_reloads() {
    let server = Hysteria2OwnerTestServer::start().await;
    let first_generation = 9_906;
    let second_generation = 9_907;
    let first_proxy = owner_test_proxy(server.address, first_generation);
    let second_proxy = owner_test_proxy(server.address, second_generation);
    let first_stop = ResidentStopSignal::shared();
    let second_stop = ResidentStopSignal::shared();
    let (first_registry, first_thread) = start_hysteria2_owner_registry(
        first_generation,
        Arc::clone(&first_stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();
    let (second_registry, second_thread) = start_hysteria2_owner_registry(
        second_generation,
        Arc::clone(&second_stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();

    let first = first_registry
        .acquire(
            first_proxy,
            QuicEndpointCallerClass::TcpData,
            owner_deadline(),
        )
        .await
        .unwrap();
    let second = second_registry
        .acquire(
            second_proxy,
            QuicEndpointCallerClass::TcpData,
            owner_deadline(),
        )
        .await
        .unwrap();
    assert_ne!(
        first.connection().stable_id(),
        second.connection().stable_id()
    );
    wait_until(|| server.auth_count.load(Ordering::Relaxed) == 2).await;
    drop(first);

    assert!(
        stop_owner_registry(first_stop, first_thread).await < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    let first_endpoint_snapshot = quic_endpoint_metrics_snapshot(first_generation);
    assert_eq!(first_endpoint_snapshot["liveStates"]["total"], 0);
    assert_eq!(first_endpoint_snapshot["endpointDriverTasks"]["live"], 0);
    assert_eq!(second_registry.metrics_snapshot()["activeOwners"], 1);
    exchange_tcp(second.connection(), "overlap-survivor.invalid:443").await;
    drop(second);

    assert!(
        stop_owner_registry(second_stop, second_thread).await
            < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    let second_endpoint_snapshot = quic_endpoint_metrics_snapshot(second_generation);
    assert_eq!(second_endpoint_snapshot["liveStates"]["total"], 0);
    assert_eq!(second_endpoint_snapshot["endpointDriverTasks"]["live"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn five_owner_reload_cycles_return_endpoint_resources_to_zero() {
    let server = Hysteria2OwnerTestServer::start().await;
    let first_generation = 9_908;

    for offset in 0..5 {
        let generation = first_generation + offset;
        let proxy = owner_test_proxy(server.address, generation);
        let stop = ResidentStopSignal::shared();
        let (registry, owner_thread) = start_hysteria2_owner_registry(
            generation,
            Arc::clone(&stop),
            RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
        )
        .unwrap();
        let lease = registry
            .acquire(
                proxy,
                QuicEndpointCallerClass::BackgroundHealth,
                owner_deadline(),
            )
            .await
            .unwrap();
        exchange_tcp(lease.connection(), "reload-cycle.invalid:443").await;
        drop(lease);
        assert!(
            stop_owner_registry(stop, owner_thread).await < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
        );
        let owner_snapshot = registry.metrics_snapshot();
        assert_eq!(owner_snapshot["registeredKeys"], 0);
        assert_eq!(owner_snapshot["activeOwners"], 0);
        assert_eq!(owner_snapshot["activeLogicalLeases"], 0);
        assert_eq!(owner_snapshot["activeUdpSessions"], 0);
        let endpoint_snapshot = quic_endpoint_metrics_snapshot(generation);
        assert_eq!(endpoint_snapshot["liveStates"]["total"], 0);
        assert_eq!(endpoint_snapshot["endpointDriverTasks"]["live"], 0);
    }
    assert_eq!(server.auth_count.load(Ordering::Relaxed), 5);
    assert_eq!(server.connection_count.load(Ordering::Relaxed), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_owner_shutdown_drains_endpoints_concurrently_and_reconciles_ownership() {
    let server = Hysteria2OwnerTestServer::start().await;
    let generation = 9_914;
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_hysteria2_owner_registry(
        generation,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();
    let mut leases = Vec::new();
    let first_proxy = owner_test_proxy_for_authority(
        &server.address.to_string(),
        generation,
        "owner-test-auth-0",
    );
    leases.push(
        registry
            .acquire(
                first_proxy,
                QuicEndpointCallerClass::BackgroundHealth,
                owner_deadline(),
            )
            .await
            .unwrap(),
    );
    let endpoint = quic_endpoint_metrics_snapshot(generation);
    let endpoint_admission_charge = endpoint["endpoints"][0]["admissionChargedBytes"]
        .as_u64()
        .unwrap() as usize;
    let admission_owner_limit = endpoint["admission"]["budget"]["maxActiveOwners"]
        .as_u64()
        .unwrap() as usize;
    let admission_byte_limit = endpoint["admission"]["budget"]["maxChargedBytes"]
        .as_u64()
        .unwrap() as usize;
    let endpoint_capacity = registry
        .resource_profile_for_test()
        .owner_limit()
        .min(admission_owner_limit)
        .min(admission_byte_limit / endpoint_admission_charge);
    let owner_count = endpoint_capacity.div_ceil(2);
    assert!(owner_count > 1);
    leases.reserve(owner_count.saturating_sub(1));
    for index in 1..owner_count {
        let proxy = owner_test_proxy_for_authority(
            &server.address.to_string(),
            generation,
            &format!("owner-test-auth-{index}"),
        );
        leases.push(
            registry
                .acquire(
                    proxy,
                    QuicEndpointCallerClass::BackgroundHealth,
                    owner_deadline(),
                )
                .await
                .unwrap(),
        );
    }
    wait_until(|| registry.metrics_snapshot()["activeOwners"] == owner_count).await;
    drop(leases);

    assert!(stop_owner_registry(stop, owner_thread).await < Duration::from_secs(2));
    let owner = registry.metrics_snapshot();
    assert_eq!(owner["registeredKeys"], 0);
    assert_eq!(owner["activeOwners"], 0);
    assert_eq!(owner["activeLogicalLeases"], 0);
    assert_eq!(owner["registryOwnershipReleased"], true);
    assert_eq!(owner["endpointDrain"]["requested"], owner_count);
    assert_eq!(owner["endpointDrain"]["completed"], owner_count);
    assert_eq!(owner["endpointDrain"]["timedOut"], 0);
    assert_eq!(owner["shutdownTimedOut"], false);
    let endpoints = quic_endpoint_metrics_snapshot(generation);
    assert_eq!(endpoints["liveStates"]["total"], 0);
    assert_eq!(endpoints["endpointDriverTasks"]["live"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ten_no_response_nodes_release_all_endpoint_resources() {
    // Saturating the process-wide QUIC admission budget would starve other
    // protocols' handshake and cancellation fixtures running in parallel.
    const CHILD: &str = "DAE_TEST_HY2_SATURATED_ENDPOINTS";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::ten_no_response_nodes_release_all_endpoint_resources"
        );
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name.split_once("::").unwrap().1, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            child.status.success() && String::from_utf8_lossy(&child.stdout).contains("1 passed"),
            "{} {}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    let blackhole = std::net::UdpSocket::bind((std::net::Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let authority = format!("localhost:{}", blackhole.local_addr().unwrap().port());
    let generation = 9_916;
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_hysteria2_owner_registry(
        generation,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();
    let node_count = 10;
    let owner_limit = registry.metrics_snapshot()["budget"]["bindings"]
        .as_u64()
        .unwrap() as usize;
    let admitted_node_count = node_count.min(owner_limit);
    let barrier = Arc::new(Barrier::new(node_count + 1));
    let mut attempts = Vec::with_capacity(node_count);
    for node in 0..node_count {
        let registry = registry.clone();
        let proxy = owner_test_proxy_for_authority(
            &authority,
            generation,
            &format!("no-response-auth-{node}"),
        );
        let barrier = Arc::clone(&barrier);
        attempts.push(tokio::spawn(async move {
            barrier.wait().await;
            registry
                .acquire(
                    proxy,
                    QuicEndpointCallerClass::BackgroundHealth,
                    AbsoluteDeadline::from_now(Instant::now(), Duration::from_millis(300)),
                )
                .await
        }));
    }
    barrier.wait().await;
    for attempt in attempts {
        let result = attempt.await.unwrap();
        assert!(
            result.is_err(),
            "a no-response node must not acquire an owner"
        );
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let owner_snapshot = registry.metrics_snapshot();
    assert_eq!(
        owner_snapshot["cumulativeBuilds"], admitted_node_count,
        "unexpected no-response owner snapshot: {owner_snapshot}"
    );
    assert_eq!(
        owner_snapshot["cumulativeBuildFailures"],
        admitted_node_count
    );
    assert_eq!(
        owner_snapshot["ownerLimitRejections"],
        node_count - admitted_node_count
    );
    assert_eq!(owner_snapshot["activeOwners"], 0);
    assert_eq!(owner_snapshot["activeLogicalLeases"], 0);
    wait_until(|| {
        let snapshot = quic_endpoint_metrics_snapshot(generation);
        snapshot["liveStates"]["total"] == 0 && snapshot["endpointDriverTasks"]["live"] == 0
    })
    .await;
    let settled_endpoint_snapshot = quic_endpoint_metrics_snapshot(generation);
    assert_eq!(settled_endpoint_snapshot["liveStates"]["total"], 0);
    assert_eq!(settled_endpoint_snapshot["endpointDriverTasks"]["live"], 0);
    assert_eq!(settled_endpoint_snapshot["chargedBytes"]["total"], 0);

    assert!(stop_owner_registry(stop, owner_thread).await < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE);
    let endpoint_snapshot = quic_endpoint_metrics_snapshot(generation);
    assert!(
        endpoint_snapshot["cumulativeCreations"].as_u64().unwrap() >= admitted_node_count as u64,
        "unexpected no-response endpoint snapshot: {endpoint_snapshot}"
    );
    assert_eq!(endpoint_snapshot["liveStates"]["total"], 0);
    assert_eq!(endpoint_snapshot["endpointDriverTasks"]["live"], 0);
    assert_eq!(endpoint_snapshot["chargedBytes"]["total"], 0);
    assert_eq!(endpoint_snapshot["chargedBytes"]["udpSocketCount"], 0);
    drop(blackhole);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hysteria2_stop_releases_stalled_handshake_on_shared_executor() {
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let generation = 91903;
    let proxy = owner_test_proxy_for_authority(
        &blackhole.local_addr().unwrap().to_string(),
        generation,
        "stop-test",
    );
    let stop = ResidentStopSignal::shared();
    let (registry, owner) = ::transport::start_hysteria2_owner_registry_on(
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
                runtime_control::AbsoluteDeadline::from_now(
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
