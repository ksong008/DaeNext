use super::*;

#[test]
fn tuic_owner_reuses_auth_and_isolates_associations_across_runtimes() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap();
    runtime.block_on(async {
        let server = TuicTestServer::start().await;
        let generation = 71;
        let proxy = tuic_proxy(server.addr, generation);
        let stop = ResidentStopSignal::shared();
        let (registry, owner_thread) =
            start_tuic_owner_registry(generation, Arc::clone(&stop), 2 * 1024 * 1024).unwrap();
        let deadline = || {
            dae_runtime_control::AbsoluteDeadline::from_now(Instant::now(), Duration::from_secs(2))
        };

        let tcp_a = {
            let registry = registry.clone();
            let proxy = proxy.clone();
            tokio::task::spawn_blocking(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                    .unwrap()
                    .block_on(registry.acquire(
                        proxy,
                        QuicEndpointCallerClass::TcpData,
                        dae_runtime_control::AbsoluteDeadline::from_now(
                            Instant::now(),
                            Duration::from_secs(2),
                        ),
                    ))
            })
            .await
            .unwrap()
            .unwrap()
        };
        let tcp_b = {
            let registry = registry.clone();
            let proxy = proxy.clone();
            tokio::task::spawn_blocking(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_io()
                    .enable_time()
                    .build()
                    .unwrap()
                    .block_on(registry.acquire(
                        proxy,
                        QuicEndpointCallerClass::BackgroundHealth,
                        dae_runtime_control::AbsoluteDeadline::from_now(
                            Instant::now(),
                            Duration::from_secs(2),
                        ),
                    ))
            })
            .await
            .unwrap()
            .unwrap()
        };
        assert_eq!(
            tcp_a.connection().stable_id(),
            tcp_b.connection().stable_id()
        );
        assert_eq!(open_tuic_echo_stream(&tcp_a, *b"tcpA").await, *b"tcpA");
        assert_eq!(open_tuic_echo_stream(&tcp_b, *b"tcpB").await, *b"tcpB");

        let mut udp_a = registry
            .acquire(proxy.clone(), QuicEndpointCallerClass::UdpData, deadline())
            .await
            .unwrap()
            .open_udp_association()
            .unwrap();
        let mut udp_b = registry
            .acquire(
                proxy.clone(),
                QuicEndpointCallerClass::ManagedDns,
                deadline(),
            )
            .await
            .unwrap()
            .open_udp_association()
            .unwrap();
        assert_ne!(udp_a.association_id(), udp_b.association_id());
        assert_eq!(exchange_tuic_udp(&mut udp_a, 1, b"udp-a").await, b"udp-a");
        assert_eq!(exchange_tuic_udp(&mut udp_b, 2, b"udp-b").await, b"udp-b");
        drop(udp_a);
        time::sleep(Duration::from_secs(
            dae_outbound::tuic::DEFAULT_TUIC_KEEPALIVE_SECS + 1,
        ))
        .await;
        assert!(server.observation.heartbeats.load(Ordering::Relaxed) >= 1);
        assert_eq!(exchange_tuic_udp(&mut udp_b, 3, b"udp-b2").await, b"udp-b2");

        time::sleep(Duration::from_millis(50)).await;
        assert_eq!(server.observation.connections.load(Ordering::Relaxed), 1);
        assert_eq!(
            server.observation.authentications.load(Ordering::Relaxed),
            1
        );
        assert_eq!(server.observation.tcp_streams.load(Ordering::Relaxed), 2);
        assert_eq!(server.observation.udp_packets.load(Ordering::Relaxed), 3);
        assert_eq!(server.observation.dissociations.load(Ordering::Relaxed), 1);

        drop(udp_b);
        drop(tcp_a);
        drop(tcp_b);
        stop.store(true, Ordering::Release);
        let joined = tokio::task::spawn_blocking(move || owner_thread.join())
            .await
            .unwrap();
        assert!(joined.is_ok());
        let metrics = registry.metrics_snapshot();
        assert_eq!(metrics["activeOwners"], 0);
        assert_eq!(metrics["activeLogicalLeases"], 0);
        assert_eq!(metrics["activeUdpAssociations"], 0);
        assert_eq!(metrics["currentUdpQueuedBytes"], 0);
        assert_eq!(metrics["shutdownTimedOut"], false);
        server.stop().await;
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tuic_owner_rebuilds_once_after_remote_close_and_invalidates_old_associations() {
    let server = TuicTestServer::start().await;
    let generation = 7_102;
    let proxy = tuic_proxy(server.addr, generation);
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) = start_tuic_owner_registry(
        generation,
        Arc::clone(&stop),
        RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
    )
    .unwrap();

    let first = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::TcpData,
            tuic_owner_deadline(),
        )
        .await
        .unwrap();
    let first_instance_id = first.instance_id();
    let mut old_association = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::UdpData,
            tuic_owner_deadline(),
        )
        .await
        .unwrap()
        .open_udp_association()
        .unwrap();
    let old_association_id = old_association.association_id();
    assert_eq!(
        exchange_tuic_udp(&mut old_association, 11, b"before-close").await,
        b"before-close"
    );
    wait_until(|| server.observation.authentications.load(Ordering::Relaxed) == 1).await;

    server.close_current();
    wait_until(|| registry.metrics_snapshot()["activeOwners"] == 0).await;
    assert!(
        old_association
            .receive_until(Some(Instant::now() + Duration::from_millis(100)))
            .await
            .is_err()
    );
    drop(old_association);
    drop(first);

    let replacement = registry
        .acquire(
            proxy.clone(),
            QuicEndpointCallerClass::BackgroundHealth,
            tuic_owner_deadline(),
        )
        .await
        .unwrap();
    assert_ne!(replacement.instance_id(), first_instance_id);
    let mut replacement_association = registry
        .acquire(
            proxy,
            QuicEndpointCallerClass::ManagedDns,
            tuic_owner_deadline(),
        )
        .await
        .unwrap()
        .open_udp_association()
        .unwrap();
    assert_ne!(replacement_association.association_id(), 0);
    assert_eq!(
        exchange_tuic_udp(&mut replacement_association, 12, b"after-close").await,
        b"after-close"
    );
    wait_until(|| server.observation.authentications.load(Ordering::Relaxed) == 2).await;
    assert_eq!(server.observation.connections.load(Ordering::Relaxed), 2);
    assert_eq!(registry.metrics_snapshot()["cumulativeBuilds"], 2);
    assert_ne!(old_association_id, 0);

    drop(replacement_association);
    drop(replacement);
    assert!(
        stop_tuic_owner_registry(stop, owner_thread).await < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_tuic_owner_resources_released(&registry, generation);
    server.stop().await;
}
