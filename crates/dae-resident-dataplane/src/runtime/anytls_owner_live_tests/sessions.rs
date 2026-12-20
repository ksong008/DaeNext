use super::*;

#[test]
fn anytls_physical_upload_backpressure_does_not_block_download_frames() {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            const UPLOAD_CHUNK_BYTES: usize = 64 * 1024;
            const UPLOAD_CHUNKS: usize = 1024;
            const RESPONSE: &[u8] = b"response while AnyTLS physical upload is blocked";

            let server = AnyTlsTestServer::start(true).await;
            let generation = 9_105;
            let proxy = anytls_proxy(server.addr, generation);
            let stop = ResidentStopSignal::shared();
            let resources = anytls_owner_resources(
                Duration::from_secs(5),
                Duration::from_secs(2),
                Duration::from_millis(100),
            );
            let (registry, owner_thread) = start_anytls_owner_registry_with_resources(
                generation,
                Arc::clone(&stop),
                RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
                resources,
            )
            .unwrap();

            let lease = registry
                .acquire(proxy, TEST_TARGET.to_owned(), anytls_owner_deadline())
                .await
                .unwrap();
            let sid = lease.sid();
            server.observation.set_latest_read_paused(true).await;
            let (mut logical_read, mut logical_write) = tokio::io::split(lease);
            let upload = tokio::spawn(async move {
                let payload = vec![0x5a; UPLOAD_CHUNK_BYTES];
                for _ in 0..UPLOAD_CHUNKS {
                    logical_write.write_all(&payload).await?;
                }
                Ok::<(), std::io::Error>(())
            });

            time::sleep(Duration::from_millis(100)).await;
            assert!(
                !upload.is_finished(),
                "AnyTLS fixture did not establish physical upload backpressure"
            );
            server
                .observation
                .inject_latest_frame(anytls_contract::CMD_PSH, sid, RESPONSE);

            let mut response = vec![0_u8; RESPONSE.len()];
            time::timeout(
                Duration::from_secs(1),
                logical_read.read_exact(&mut response),
            )
            .await
            .expect("AnyTLS download stalled behind physical upload backpressure")
            .unwrap();
            assert_eq!(response, RESPONSE);

            stop_anytls_owner_registry_promptly(stop, owner_thread).await;
            assert!(
                time::timeout(Duration::from_secs(1), upload)
                    .await
                    .expect("owner shutdown must unblock the logical writer")
                    .unwrap()
                    .is_err()
            );
            drop(logical_read);
            assert_anytls_owner_resources_released(&registry);
            server.stop().await;
        });
}

#[test]
fn anytls_owner_reuses_one_auth_across_caller_runtimes_and_drops_late_sid_frames() {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            let server = AnyTlsTestServer::start(true).await;
            let generation = 9_101;
            let proxy = anytls_proxy(server.addr, generation);
            let stop = ResidentStopSignal::shared();
            let resources = anytls_owner_resources(
                Duration::from_secs(5),
                Duration::from_secs(2),
                Duration::from_millis(100),
            );
            let (registry, owner_thread) = start_anytls_owner_registry_with_resources(
                generation,
                Arc::clone(&stop),
                RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
                resources,
            )
            .unwrap();

            let mut first = acquire_from_fresh_runtime(registry.clone(), proxy.clone()).await;
            assert_eq!(first.sid(), 1);
            assert!(!first.reused());
            let physical_instance = first.physical_instance_id();
            let updated_padding = b"stop=20\n4=30-30";
            server
                .observation
                .inject_latest_frame(anytls_contract::CMD_SERVER_SETTINGS, 0, b"v=2");
            server.observation.inject_latest_frame(
                anytls_contract::CMD_UPDATE_PADDING,
                0,
                updated_padding,
            );
            wait_until(|| {
                let snapshot = registry.metrics_snapshot();
                snapshot["peerVersion"] == 2 && snapshot["cumulativePaddingUpdates"] == 1
            })
            .await;
            assert_echo(&mut first, b"first").await;
            let first_sid = first.sid();
            first.shutdown().await.unwrap();
            let idle = wait_until(|| registry.metrics_snapshot()["idlePhysicalSessions"] == 1);
            if cfg!(feature = "test-anytls-legacy-frame-reader") {
                idle.await;
            } else {
                // The test server consumes FIN and sends no FIN of its own.
                time::timeout(Duration::from_millis(250), idle)
                    .await
                    .expect("a peer FIN must not be needed to make the session reusable");
            }
            assert_eq!(
                time::timeout(Duration::from_secs(1), first.read(&mut [0]))
                    .await
                    .expect("the retired logical stream must reach EOF before session reuse")
                    .unwrap(),
                0
            );
            drop(first);

            let mut second = acquire_from_fresh_runtime(registry.clone(), proxy.clone()).await;
            assert_eq!(second.physical_instance_id(), physical_instance);
            assert_eq!(second.sid(), 2);
            assert!(second.reused());
            server.observation.inject_latest_frame(
                anytls_contract::CMD_PSH,
                first_sid,
                b"late-first-stream",
            );
            wait_until(|| registry.metrics_snapshot()["lateFrames"] == 1).await;
            assert_echo(&mut second, b"second").await;
            second.shutdown().await.unwrap();
            drop(second);
            wait_until(|| registry.metrics_snapshot()["idlePhysicalSessions"] == 1).await;

            let udp_target: SocketAddr = "192.0.2.20:5353".parse().unwrap();
            let udp = super::super::udp::exercise_anytls_udp_stream_session(
                proxy.clone(),
                registry.clone(),
                udp_target,
                b"udp-payload",
                anytls_owner_deadline(),
            )
            .await
            .unwrap();
            assert_eq!(udp.payload, b"udp-payload");
            assert_eq!(udp.sid, 3);
            assert_eq!(udp.physical_instance_id, physical_instance);
            assert!(udp.reused);
            wait_until(|| registry.metrics_snapshot()["idlePhysicalSessions"] == 1).await;

            server.observation.close_latest_connection();
            wait_until(|| {
                let snapshot = registry.metrics_snapshot();
                snapshot["registeredPhysicalSessions"] == 0
                    && snapshot["activePhysicalSessions"] == 0
            })
            .await;
            let mut replacement = acquire_from_fresh_runtime(registry.clone(), proxy.clone()).await;
            assert_ne!(replacement.physical_instance_id(), physical_instance);
            assert_eq!(replacement.sid(), 1);
            assert!(!replacement.reused());
            assert_echo(&mut replacement, b"replacement").await;
            replacement.shutdown().await.unwrap();
            drop(replacement);
            wait_until(|| registry.metrics_snapshot()["idlePhysicalSessions"] == 1).await;

            assert_eq!(server.observation.connections.load(Ordering::Relaxed), 2);
            assert_eq!(
                server.observation.authentications.load(Ordering::Relaxed),
                2
            );
            assert_eq!(
                server
                    .observation
                    .invalid_authentications
                    .load(Ordering::Relaxed),
                0
            );
            assert_eq!(
                server
                    .observation
                    .logical_settings
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone(),
                vec![(1, 1), (1, 2), (1, 3), (2, 1)]
            );
            let updated_settings = AnyTlsPaddingScheme::parse(updated_padding)
                .unwrap()
                .settings_bytes();
            let setting_payloads = server
                .observation
                .logical_setting_payloads
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            assert_eq!(setting_payloads[0], anytls_link::settings_bytes());
            assert_eq!(setting_payloads[1], anytls_link::settings_bytes());
            assert_eq!(setting_payloads[2], anytls_link::settings_bytes());
            assert_eq!(setting_payloads[3], updated_settings);
            let snapshot = registry.metrics_snapshot();
            assert_eq!(snapshot["mode"], "bounded-idle-reuse");
            assert_eq!(snapshot["concurrentLogicalMultiplexing"], false);
            assert!(
                snapshot["cumulativePaddingWasteFrames"]
                    .as_u64()
                    .unwrap_or(0)
                    >= 1
            );

            stop_anytls_owner_registry(stop, owner_thread).await;
            assert_anytls_owner_resources_released(&registry);
            server.stop().await;
        });
}

#[test]
fn anytls_udp_sends_one_bounded_initial_payload_before_synack_and_preserves_early_response() {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            let server = AnyTlsTestServer::start_with_synack_policy(
                true,
                AnyTlsTestSynackPolicy::AfterFirstPayloadWithEarlyResponse,
            )
            .await;
            let generation = 9_103;
            let proxy = anytls_proxy(server.addr, generation);
            let stop = ResidentStopSignal::shared();
            let resources = anytls_owner_resources(
                Duration::from_secs(5),
                Duration::from_secs(2),
                Duration::from_millis(100),
            );
            let (registry, owner_thread) = start_anytls_owner_registry_with_resources(
                generation,
                Arc::clone(&stop),
                RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
                resources,
            )
            .unwrap();

            let udp_target: SocketAddr = "192.0.2.53:5353".parse().unwrap();
            let udp_payload = b"udp-before-synack";
            let udp = super::super::udp::exercise_anytls_udp_stream_session(
                proxy.clone(),
                registry.clone(),
                udp_target,
                udp_payload,
                anytls_owner_deadline(),
            )
            .await
            .unwrap();
            assert_eq!(udp.payload, udp_payload);
            assert!(!udp.reused);

            let application_payloads = server
                .observation
                .logical_application_payloads
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            assert_eq!(application_payloads.len(), 1);
            assert_eq!(application_payloads[0].0, 1);
            assert_eq!(application_payloads[0].1, udp.sid);
            let decoded =
                dae_outbound::anytls::decode_packet_first_write(&application_payloads[0].2)
                    .unwrap();
            assert_eq!(
                decoded.target.as_deref(),
                Some(udp_target.to_string().as_str())
            );
            assert_eq!(decoded.payload, udp_payload);

            wait_until(|| registry.metrics_snapshot()["idlePhysicalSessions"] == 1).await;
            let mut tcp = registry
                .acquire(
                    proxy.clone(),
                    TEST_TARGET.to_owned(),
                    anytls_owner_deadline(),
                )
                .await
                .unwrap();
            assert!(tcp.reused());
            assert_eq!(tcp.physical_instance_id(), udp.physical_instance_id);
            assert_echo(&mut tcp, b"tcp-after-udp").await;
            tcp.shutdown().await.unwrap();
            drop(tcp);

            stop_anytls_owner_registry(stop, owner_thread).await;
            assert_anytls_owner_resources_released(&registry);
            server.stop().await;
        });
}
