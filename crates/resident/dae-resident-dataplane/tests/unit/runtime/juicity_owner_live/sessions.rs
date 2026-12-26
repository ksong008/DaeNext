use super::*;

#[test]
fn juicity_owner_reuses_auth_and_persistent_udp_streams_across_runtimes() {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            let server = JuicityTestServer::start().await;
            let generation = 8_101;
            let proxy = juicity_proxy(server.addr, generation);
            let stop = ResidentStopSignal::shared();
            let (registry, owner_thread) = start_juicity_owner_registry(
                generation,
                Arc::clone(&stop),
                RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
            )
            .unwrap();

            let acquire_from_runtime = |caller| {
                let registry = registry.clone();
                let proxy = proxy.clone();
                tokio::task::spawn_blocking(move || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_io()
                        .enable_time()
                        .build()
                        .unwrap()
                        .block_on(registry.acquire(proxy, caller, juicity_owner_deadline()))
                })
            };
            let tcp_a = acquire_from_runtime(QuicEndpointCallerClass::TcpData)
                .await
                .unwrap()
                .unwrap();
            let tcp_b = acquire_from_runtime(QuicEndpointCallerClass::BackgroundHealth)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(tcp_a.physical_owner_id(), tcp_b.physical_owner_id());
            assert!(tcp_a.auth_token_nonzero());
            let (echo_a, echo_b) = tokio::join!(
                open_juicity_echo_stream(&tcp_a, *b"tcp1"),
                open_juicity_echo_stream(&tcp_b, *b"tcp2"),
            );
            assert_eq!(echo_a, *b"tcp1");
            assert_eq!(echo_b, *b"tcp2");

            let target: SocketAddr = TEST_UDP_TARGET.parse().unwrap();
            let (udp_a_owner, udp_a) = exercise_juicity_udp_stream_session(
                proxy.clone(),
                registry.clone(),
                target,
                &[b"udp-a1", b"udp-a2"],
            )
            .await
            .unwrap();
            assert_eq!(udp_a_owner, tcp_a.physical_owner_id());
            assert_eq!(udp_a, [b"udp-a1".to_vec(), b"udp-a2".to_vec()]);
            let (udp_b_owner, udp_b) = exercise_juicity_udp_stream_session(
                proxy.clone(),
                registry.clone(),
                target,
                &[b"udp-b1"],
            )
            .await
            .unwrap();
            assert_eq!(udp_b_owner, udp_a_owner);
            assert_eq!(udp_b, [b"udp-b1".to_vec()]);

            wait_until(|| server.observation.authentications.load(Ordering::Relaxed) == 1).await;
            assert_eq!(server.observation.connections.load(Ordering::Relaxed), 1);
            assert_eq!(server.observation.tcp_streams.load(Ordering::Relaxed), 2);
            assert_eq!(server.observation.udp_streams.load(Ordering::Relaxed), 2);
            assert_eq!(server.observation.udp_packets.load(Ordering::Relaxed), 3);
            assert_eq!(registry.metrics_snapshot()["cumulativeBuilds"], 1);

            drop(tcp_a);
            drop(tcp_b);
            assert!(
                stop_juicity_owner_registry(stop, owner_thread).await
                    < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
            );
            assert_juicity_owner_resources_released(&registry, generation);
            server.stop().await;
        });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn juicity_owner_expands_a_bounded_pool_only_after_stream_capacity_is_used() {
    let server = JuicityTestServer::start().await;
    let generation = 8_102;
    let resources =
        JuicityOwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory)
            .with_owner_limit(2)
            .with_pool_shape(2, 2, 1);
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) =
        super::super::juicity_owner::start_juicity_owner_registry_with_resources(
            generation,
            Arc::clone(&stop),
            RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
            resources,
        )
        .unwrap();
    let proxy = juicity_proxy(server.addr, generation);

    let first = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::TcpData,
            juicity_owner_deadline(),
        )
        .await
        .unwrap();
    let second = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::UdpData,
            juicity_owner_deadline(),
        )
        .await
        .unwrap();
    assert_ne!(first.connection_stable_id(), second.connection_stable_id());
    assert_eq!(registry.metrics_snapshot()["activePhysicalOwners"], 2);
    assert_eq!(registry.metrics_snapshot()["cumulativeBuilds"], 2);
    let capacity_error = match registry
        .acquire(
            proxy,
            QuicEndpointCallerClass::ManagedDns,
            juicity_owner_deadline(),
        )
        .await
    {
        Ok(_) => panic!("the bounded Juicity connection pool must reject excess leases"),
        Err(error) => error,
    };
    assert!(capacity_error.contains("bounded capacity"));
    assert_eq!(open_juicity_echo_stream(&first, *b"one1").await, *b"one1");
    assert_eq!(open_juicity_echo_stream(&second, *b"two2").await, *b"two2");

    drop(first);
    drop(second);
    assert!(
        stop_juicity_owner_registry(stop, owner_thread).await
            < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_juicity_owner_resources_released(&registry, generation);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn juicity_owner_rebuilds_once_after_remote_close() {
    let server = JuicityTestServer::start().await;
    let generation = 8_103;
    let proxy = juicity_proxy(server.addr, generation);
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_juicity_owner_registry(
        generation,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();
    let old = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::TcpData,
            juicity_owner_deadline(),
        )
        .await
        .unwrap();
    let old_id = old.physical_owner_id();
    assert_eq!(open_juicity_echo_stream(&old, *b"old1").await, *b"old1");
    server.close_current();
    wait_until(|| registry.metrics_snapshot()["remoteCloses"] == 1).await;
    assert!(old.open_stream(juicity_owner_deadline()).await.is_err());

    let replacement = registry
        .acquire(
            proxy,
            QuicEndpointCallerClass::BackgroundHealth,
            juicity_owner_deadline(),
        )
        .await
        .unwrap();
    assert_ne!(replacement.physical_owner_id(), old_id);
    assert_eq!(
        open_juicity_echo_stream(&replacement, *b"new2").await,
        *b"new2"
    );
    wait_until(|| server.observation.authentications.load(Ordering::Relaxed) == 2).await;
    assert_eq!(registry.metrics_snapshot()["cumulativeBuilds"], 2);

    drop(old);
    drop(replacement);
    assert!(
        stop_juicity_owner_registry(stop, owner_thread).await
            < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_juicity_owner_resources_released(&registry, generation);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn juicity_auth_write_is_not_reported_as_server_acceptance() {
    let server = JuicityTestServer::start_rejecting_auth().await;
    let generation = 8_104;
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_juicity_owner_registry(
        generation,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();
    let acquired = registry
        .acquire(
            juicity_proxy(server.addr, generation),
            QuicEndpointCallerClass::TcpData,
            juicity_owner_deadline(),
        )
        .await;
    wait_until(|| server.observation.authentications.load(Ordering::Relaxed) == 1).await;
    if let Ok(lease) = acquired {
        wait_until(|| registry.metrics_snapshot()["remoteCloses"] == 1).await;
        assert!(lease.open_stream(juicity_owner_deadline()).await.is_err());
        drop(lease);
    }
    assert_eq!(registry.metrics_snapshot()["cumulativeBuilds"], 1);

    assert!(
        stop_juicity_owner_registry(stop, owner_thread).await
            < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_juicity_owner_resources_released(&registry, generation);
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rated_juicity_pool_limits_reject_overflow_and_reuse_released_capacity() {
    use ResidentRuntimeProfile::{Balanced, HighPerformance, LowMemory};

    for (profile, limit) in [(LowMemory, 64), (Balanced, 256), (HighPerformance, 1_024)] {
        let server = JuicityTestServer::start().await;
        let generation = 82_000 + limit as u64;
        let resources = JuicityOwnerResourceProfile::from_runtime_profile(profile);
        let stop = ResidentStopSignal::shared();
        let (registry, owner_thread) =
            super::super::juicity_owner::start_juicity_owner_registry_with_resources(
                generation,
                Arc::clone(&stop),
                RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
                resources,
            )
            .unwrap();
        let proxy = juicity_proxy(server.addr, generation);
        let mut leases = Vec::with_capacity(limit);
        for i in 0..limit {
            let caller = if i % 2 == 0 {
                QuicEndpointCallerClass::UdpData
            } else {
                QuicEndpointCallerClass::TcpData
            };
            leases.push(
                registry
                    .acquire(proxy.clone(), caller, juicity_owner_deadline())
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(
            registry.metrics_snapshot()["activePhysicalOwners"],
            resources.connections_per_pool()
        );
        assert_eq!(registry.metrics_snapshot()["activeLogicalLeases"], limit);
        let overflow = registry
            .acquire(
                proxy.clone(),
                QuicEndpointCallerClass::UdpData,
                juicity_owner_deadline(),
            )
            .await;
        assert!(matches!(overflow, Err(e) if e.contains("bounded capacity")));
        let last = leases.pop().unwrap();
        let id = last.connection_stable_id();
        drop(last);
        let replacement = registry
            .acquire(
                proxy,
                QuicEndpointCallerClass::TcpData,
                juicity_owner_deadline(),
            )
            .await
            .unwrap();
        assert_eq!(replacement.connection_stable_id(), id);
        assert_eq!(
            open_juicity_echo_stream(&replacement, *b"full").await,
            *b"full"
        );
        drop(replacement);
        drop(leases);
        stop_juicity_owner_registry(stop, owner_thread).await;
        assert_juicity_owner_resources_released(&registry, generation);
        server.stop().await;
    }
}
