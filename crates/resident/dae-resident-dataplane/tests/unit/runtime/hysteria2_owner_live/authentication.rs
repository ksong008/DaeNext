use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generation_owner_isolates_udp_and_reuses_each_connection_across_runtimes() {
    let server = Hysteria2OwnerTestServer::start().await;
    let generation = 9_902;
    let proxy = owner_test_proxy(server.address, generation);
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_hysteria2_owner_registry(
        generation,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();

    let primary = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::TcpData,
            owner_deadline(),
        )
        .await
        .unwrap();
    let first_connection_id = primary.connection().stable_id();
    wait_until(|| server.auth_count.load(Ordering::Relaxed) == 1).await;

    let mut caller_threads = Vec::new();
    let mut caller_results = Vec::new();
    for caller in [
        QuicEndpointCallerClass::UdpData,
        QuicEndpointCallerClass::ConfiguredDns,
        QuicEndpointCallerClass::ManagedDns,
        QuicEndpointCallerClass::BackgroundHealth,
    ] {
        let registry = registry.clone();
        let proxy = proxy.clone();
        let (sender, receiver) = oneshot::channel();
        caller_threads.push(std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            let result = runtime.block_on(async move {
                registry
                    .acquire(proxy, caller, owner_deadline())
                    .await
                    .map(|lease| lease.connection().stable_id())
            });
            let _ = sender.send(result);
        }));
        caller_results.push((caller, receiver));
    }
    let mut udp_connection_id = None;
    for (caller, result) in caller_results {
        let connection_id = result.await.unwrap().unwrap();
        if caller == QuicEndpointCallerClass::UdpData {
            assert_ne!(connection_id, first_connection_id);
            udp_connection_id = Some(connection_id);
        } else {
            assert_eq!(connection_id, first_connection_id);
        }
    }
    for thread in caller_threads {
        thread.join().unwrap();
    }
    assert_eq!(server.auth_count.load(Ordering::Relaxed), 2);

    tokio::join!(
        exchange_tcp(primary.connection(), "tcp-a.invalid:443"),
        exchange_tcp(primary.connection(), "tcp-b.invalid:443")
    );
    let mut udp_a = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::UdpData,
            owner_deadline(),
        )
        .await
        .unwrap()
        .open_udp_session()
        .unwrap();
    let mut udp_b = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::UdpData,
            owner_deadline(),
        )
        .await
        .unwrap()
        .open_udp_session()
        .unwrap();
    assert_ne!(udp_a.session_id(), udp_b.session_id());
    assert_eq!(Some(udp_b.connection().stable_id()), udp_connection_id);
    exchange_udp(&mut udp_a, "udp-a.invalid:53", b"a-one").await;
    exchange_udp(&mut udp_b, "udp-b.invalid:53", b"b-one").await;
    drop(udp_a);
    exchange_udp(&mut udp_b, "udp-b.invalid:53", b"b-two").await;

    server.close_current();
    wait_until(|| registry.metrics_snapshot()["activeOwners"] == 1).await;
    assert!(
        udp_b
            .receive_until(Some(Instant::now() + Duration::from_millis(100)))
            .await
            .is_err()
    );
    drop(udp_b);
    drop(primary);

    let replacement = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::UdpData,
            owner_deadline(),
        )
        .await
        .unwrap();
    assert_ne!(
        Some(replacement.connection().stable_id()),
        udp_connection_id
    );
    wait_until(|| server.auth_count.load(Ordering::Relaxed) == 3).await;
    assert_eq!(server.connection_count.load(Ordering::Relaxed), 3);
    let mut replacement_udp = replacement.open_udp_session().unwrap();
    exchange_udp(&mut replacement_udp, "udp-rebuilt.invalid:53", b"rebuilt").await;
    drop(replacement_udp);

    assert!(stop_owner_registry(stop, owner_thread).await < Duration::from_secs(2));
    let owner_snapshot = registry.metrics_snapshot();
    assert_eq!(owner_snapshot["activeOwners"], 0);
    assert_eq!(owner_snapshot["activeLogicalLeases"], 0);
    assert_eq!(owner_snapshot["activeUdpSessions"], 0);
    assert_eq!(owner_snapshot["activeUdpSessionQuarantine"], 0);
    let endpoint_snapshot = quic_endpoint_metrics_snapshot(generation);
    assert_eq!(endpoint_snapshot["liveStates"]["total"], 0);
    assert_eq!(endpoint_snapshot["endpointDriverTasks"]["live"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_owner_carries_tcp_and_udp_and_releases_endpoint_resources() {
    let server =
        Hysteria2OwnerTestServer::start_on(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
            .await;
    let generation = 9_915;
    let proxy = owner_test_proxy(server.address, generation);
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_hysteria2_owner_registry(
        generation,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();

    let tcp = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::TcpData,
            owner_deadline(),
        )
        .await
        .unwrap();
    assert!(tcp.connection().remote_address().is_ipv6());
    exchange_tcp(tcp.connection(), "ipv6-tcp.invalid:443").await;

    let mut udp = registry
        .acquire(proxy, QuicEndpointCallerClass::UdpData, owner_deadline())
        .await
        .unwrap()
        .open_udp_session()
        .unwrap();
    assert_ne!(udp.connection().stable_id(), tcp.connection().stable_id());
    exchange_udp(&mut udp, "[2001:db8::53]:53", b"ipv6-udp").await;
    drop(udp);
    drop(tcp);

    assert!(stop_owner_registry(stop, owner_thread).await < Duration::from_secs(2));
    let owner_snapshot = registry.metrics_snapshot();
    assert_eq!(owner_snapshot["activeOwners"], 0);
    assert_eq!(owner_snapshot["activeLogicalLeases"], 0);
    assert_eq!(owner_snapshot["activeUdpSessions"], 0);
    let endpoint_snapshot = quic_endpoint_metrics_snapshot(generation);
    assert_eq!(endpoint_snapshot["liveStates"]["total"], 0);
    assert_eq!(endpoint_snapshot["endpointDriverTasks"]["live"], 0);
    assert_eq!(endpoint_snapshot["chargedBytes"]["total"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_auth_waiter_does_not_cancel_the_generation_owner_build() {
    let server =
        Hysteria2OwnerTestServer::start_with_auth(Hysteria2OwnerAuthBehavior::WaitForRelease).await;
    let generation = 9_903;
    let proxy = owner_test_proxy(server.address, generation);
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_hysteria2_owner_registry(
        generation,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();

    let first_registry = registry.clone();
    let first_proxy = proxy.clone();
    let first = tokio::spawn(async move {
        first_registry
            .acquire(
                first_proxy,
                QuicEndpointCallerClass::TcpData,
                owner_deadline(),
            )
            .await
    });
    wait_until(|| server.auth_count.load(Ordering::Relaxed) == 1).await;

    let observer_registry = registry.clone();
    let observer_proxy = proxy.clone();
    let observer = tokio::spawn(async move {
        observer_registry
            .acquire(
                observer_proxy,
                QuicEndpointCallerClass::ManagedDns,
                owner_deadline(),
            )
            .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    first.abort();
    match first.await {
        Err(error) => assert!(error.is_cancelled()),
        Ok(_) => panic!("the first acquisition waiter must be cancelled"),
    }
    server.release_auth();

    let lease = observer.await.unwrap().unwrap();
    exchange_tcp(lease.connection(), "cancelled-waiter.invalid:443").await;
    assert_eq!(server.auth_count.load(Ordering::Relaxed), 1);
    assert_eq!(server.connection_count.load(Ordering::Relaxed), 1);
    assert_eq!(registry.metrics_snapshot()["cumulativeBuilds"], 1);
    drop(lease);

    assert!(stop_owner_registry(stop, owner_thread).await < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE);
    let endpoint_snapshot = quic_endpoint_metrics_snapshot(generation);
    assert_eq!(endpoint_snapshot["liveStates"]["total"], 0);
    assert_eq!(endpoint_snapshot["endpointDriverTasks"]["live"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn simultaneous_auth_failure_waiters_share_one_connection_attempt() {
    let server =
        Hysteria2OwnerTestServer::start_with_auth(Hysteria2OwnerAuthBehavior::Reject).await;
    let generation = 9_904;
    let proxy = owner_test_proxy(server.address, generation);
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_hysteria2_owner_registry(
        generation,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();
    let waiter_count = 8;
    let barrier = Arc::new(Barrier::new(waiter_count + 1));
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
                    owner_deadline(),
                )
                .await
                .err()
                .expect("rejected authentication must fail acquisition")
        }));
    }
    barrier.wait().await;

    for waiter in waiters {
        let error = waiter.await.unwrap();
        assert!(
            error.contains("authentication rejected")
                || error.contains("operation=hysteria2-owner-auth")
                || error.contains("authenticate Hysteria2 owner"),
            "unexpected shared authentication failure: {error}"
        );
    }
    assert_eq!(server.auth_count.load(Ordering::Relaxed), 1);
    assert_eq!(server.connection_count.load(Ordering::Relaxed), 1);
    let owner_snapshot = registry.metrics_snapshot();
    assert_eq!(owner_snapshot["cumulativeBuilds"], 1);
    assert_eq!(owner_snapshot["cumulativeBuildFailures"], 1);

    assert!(stop_owner_registry(stop, owner_thread).await < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE);
    let endpoint_snapshot = quic_endpoint_metrics_snapshot(generation);
    assert_eq!(endpoint_snapshot["liveStates"]["total"], 0);
    assert_eq!(endpoint_snapshot["endpointDriverTasks"]["live"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_only_auth_rejects_udp_on_the_datagram_connection() {
    let server =
        Hysteria2OwnerTestServer::start_with_auth(Hysteria2OwnerAuthBehavior::TcpOnly).await;
    let generation = 9_905;
    let proxy = owner_test_proxy(server.address, generation);
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_hysteria2_owner_registry(
        generation,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();

    let tcp = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::TcpData,
            owner_deadline(),
        )
        .await
        .unwrap();
    let connection_id = tcp.connection().stable_id();
    exchange_tcp(tcp.connection(), "tcp-only.invalid:443").await;
    let udp_transport = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::UdpData,
            owner_deadline(),
        )
        .await
        .unwrap();
    assert_ne!(udp_transport.connection().stable_id(), connection_id);
    let error = match udp_transport.open_udp_session() {
        Ok(_) => panic!("TCP-only Hysteria2 auth must reject a UDP session"),
        Err(error) => error,
    };
    assert!(error.contains("did not negotiate UDP support"));
    assert_eq!(server.auth_count.load(Ordering::Relaxed), 2);
    assert_eq!(server.connection_count.load(Ordering::Relaxed), 2);
    drop(tcp);

    assert!(stop_owner_registry(stop, owner_thread).await < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE);
    let endpoint_snapshot = quic_endpoint_metrics_snapshot(generation);
    assert_eq!(endpoint_snapshot["liveStates"]["total"], 0);
    assert_eq!(endpoint_snapshot["endpointDriverTasks"]["live"], 0);
}
