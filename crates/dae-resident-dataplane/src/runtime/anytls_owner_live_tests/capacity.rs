use super::*;

#[test]
fn anytls_owner_identity_partitions_tls_security_and_parent_transport() {
    let base = anytls_proxy("127.0.0.1:443".parse().unwrap(), 9_104);
    let base_digest = super::super::anytls_owner::anytls_owner_key_digest_for_test(base.plan());

    let mut fingerprinted = base.plan().clone();
    fingerprinted.utls_fingerprint = Some(plan::ResidentUtlsFingerprintPlan {
        source: "link fp",
        requested: "chrome".to_owned(),
        name: "chrome".to_owned(),
        canonical: "chrome_auto".to_owned(),
        family: dae_outbound::shared_transport::UTLS_FAMILY_CHROME.to_owned(),
        client: "chrome".to_owned(),
        randomized: false,
        alpn_policy: "fingerprint-default".to_owned(),
        default_alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
    });
    assert_ne!(
        base_digest,
        super::super::anytls_owner::anytls_owner_key_digest_for_test(&fingerprinted)
    );

    let mut reality = base.plan().clone();
    reality.tls = "reality".to_owned();
    reality.reality = Some(plan::ResidentRealityUnderlayPlan {
        public_key: [7_u8; 32],
        short_id: vec![1, 2, 3, 4],
        spider_x: "/probe".to_owned(),
        mldsa65_verify: None,
    });
    assert_ne!(
        base_digest,
        super::super::anytls_owner::anytls_owner_key_digest_for_test(&reality)
    );

    let mut parent = base.plan().clone();
    parent.handler = plan::ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    };
    let mut chained = base.plan().clone();
    chained.chain_parent = Some(Arc::new(parent));
    assert_ne!(
        base_digest,
        super::super::anytls_owner::anytls_owner_key_digest_for_test(&chained)
    );
}

#[test]
fn anytls_owner_bounds_concurrent_physical_sessions_probes_idle_and_expires() {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            let server = AnyTlsTestServer::start(true).await;
            let generation = 9_102;
            let proxy = anytls_proxy(server.addr, generation);
            let stop = ResidentStopSignal::shared();
            let resources = anytls_owner_resources(
                Duration::from_millis(180),
                Duration::from_millis(25),
                Duration::from_millis(80),
            );
            let (registry, owner_thread) = start_anytls_owner_registry_with_resources(
                generation,
                Arc::clone(&stop),
                RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
                resources,
            )
            .unwrap();

            let mut first = registry
                .acquire(
                    proxy.clone(),
                    TEST_TARGET.to_owned(),
                    anytls_owner_deadline(),
                )
                .await
                .unwrap();
            let mut concurrent = registry
                .acquire(
                    proxy.clone(),
                    TEST_TARGET.to_owned(),
                    anytls_owner_deadline(),
                )
                .await
                .unwrap();
            assert_ne!(
                first.physical_instance_id(),
                concurrent.physical_instance_id()
            );
            assert_echo(&mut first, b"flow-a").await;
            assert_echo(&mut concurrent, b"flow-b").await;
            let admitted_instances = [
                first.physical_instance_id(),
                concurrent.physical_instance_id(),
            ];
            first.shutdown().await.unwrap();
            concurrent.shutdown().await.unwrap();
            drop(first);
            drop(concurrent);
            wait_until(|| {
                let snapshot = registry.metrics_snapshot();
                snapshot["registeredPhysicalSessions"] == 1 && snapshot["idlePhysicalSessions"] == 1
            })
            .await;

            time::sleep(Duration::from_millis(40)).await;
            let mut reused = registry
                .acquire(
                    proxy.clone(),
                    TEST_TARGET.to_owned(),
                    anytls_owner_deadline(),
                )
                .await
                .unwrap();
            assert!(admitted_instances.contains(&reused.physical_instance_id()));
            assert!(reused.reused());
            assert!(server.observation.heartbeats.load(Ordering::Relaxed) >= 1);
            let reused_instance = reused.physical_instance_id();
            assert_echo(&mut reused, b"flow-c").await;
            reused.shutdown().await.unwrap();
            drop(reused);
            wait_until(|| registry.metrics_snapshot()["registeredPhysicalSessions"] == 0).await;

            let rebuilt = registry
                .acquire(
                    proxy.clone(),
                    TEST_TARGET.to_owned(),
                    anytls_owner_deadline(),
                )
                .await
                .unwrap();
            assert_ne!(rebuilt.physical_instance_id(), reused_instance);
            drop(rebuilt);

            stop_anytls_owner_registry(stop, owner_thread).await;
            assert_anytls_owner_resources_released(&registry);
            server.stop().await;
        });
}

#[test]
fn anytls_owner_rebuilds_after_idle_probe_failure_and_releases_five_generations() {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            let server = AnyTlsTestServer::start(false).await;
            for offset in 0..5_u64 {
                let generation = 9_200 + offset;
                let proxy = anytls_proxy(server.addr, generation);
                let stop = ResidentStopSignal::shared();
                let resources = anytls_owner_resources(
                    Duration::from_secs(1),
                    Duration::from_millis(20),
                    Duration::from_millis(35),
                );
                let (registry, owner_thread) = start_anytls_owner_registry_with_resources(
                    generation,
                    Arc::clone(&stop),
                    RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
                    resources,
                )
                .unwrap();

                let mut first = registry
                    .acquire(
                        proxy.clone(),
                        TEST_TARGET.to_owned(),
                        anytls_owner_deadline(),
                    )
                    .await
                    .unwrap();
                assert_echo(&mut first, b"before-probe").await;
                let first_instance = first.physical_instance_id();
                first.shutdown().await.unwrap();
                drop(first);
                wait_until(|| registry.metrics_snapshot()["idlePhysicalSessions"] == 1).await;
                time::sleep(Duration::from_millis(30)).await;

                let mut rebuilt = registry
                    .acquire(
                        proxy.clone(),
                        TEST_TARGET.to_owned(),
                        anytls_owner_deadline(),
                    )
                    .await
                    .unwrap();
                assert_ne!(rebuilt.physical_instance_id(), first_instance);
                assert_echo(&mut rebuilt, b"after-probe").await;
                rebuilt.shutdown().await.unwrap();
                drop(rebuilt);
                assert!(
                    registry.metrics_snapshot()["cumulativeIdleProbeFailures"]
                        .as_u64()
                        .unwrap_or(0)
                        >= 1
                );

                stop_anytls_owner_registry(stop, owner_thread).await;
                assert_anytls_owner_resources_released(&registry);
            }
            assert!(server.observation.connections.load(Ordering::Relaxed) >= 10);
            assert!(!server.respond_to_heartbeats.load(Ordering::Relaxed));
            server.stop().await;
        });
}
