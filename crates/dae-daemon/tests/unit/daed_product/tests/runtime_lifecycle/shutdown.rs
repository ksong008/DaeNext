use super::*;

#[test]
pub(crate) fn runtime_stop_clears_reload_traffic_carry() {
    let manager = ProductRuntimeManager::new();
    {
        let mut inner = manager.inner().lock().unwrap();
        inner.traffic_carry = RuntimeTrafficCarry {
            upload_total: 100,
            download_total: 200,
            ..RuntimeTrafficCarry::default()
        };
        inner.runtime_started_at = Some("2026-06-15T01:00:00.000Z".to_owned());
    }

    manager.stop().unwrap();

    let inner = manager.inner().lock().unwrap();
    assert_eq!(inner.traffic_carry, RuntimeTrafficCarry::default());
    assert_eq!(inner.runtime_started_at, None);
}

#[test]
pub(crate) fn runtime_stop_records_cleanup_lifecycle_for_fake_runtime() {
    let manager = ProductRuntimeManager::new();
    {
        let mut inner = manager.inner().lock().unwrap();
        inner.runtime = Some(ProductRuntimeInstance::Fake(FakeProductRuntime {
            started_at: "2026-06-23T01:00:00.000Z".to_owned(),
            tproxy_port: 12345,
        }));
        inner.runtime_started_at = Some("2026-06-23T01:00:00.000Z".to_owned());
    }

    let report = manager.stop().unwrap();
    assert_eq!(report["wasRunning"], json!(true));
    assert_eq!(report["cleanupStarted"], json!(true));
    assert_eq!(report["cleanupMode"], json!("background-stop"));
    assert!(report["cleanupReport"].is_null());
    assert!(manager.wait_for_cleanup_idle(std::time::Duration::from_secs(1)));

    let summary = manager.summary();
    assert_eq!(summary["state"], json!("stopped"));
    assert_eq!(summary["cleanup"]["state"], json!("done"));
    assert_eq!(summary["cleanup"]["running"], json!(false));
    assert_eq!(summary["cleanup"]["lastReport"]["status"], json!("pass"));
}

#[test]
pub(crate) fn runtime_signal_stop_waits_for_cleanup_report() {
    let manager = ProductRuntimeManager::new();
    {
        let mut inner = manager.inner().lock().unwrap();
        inner.runtime = Some(ProductRuntimeInstance::Fake(FakeProductRuntime {
            started_at: "2026-06-23T01:00:00.000Z".to_owned(),
            tproxy_port: 12345,
        }));
        inner.runtime_started_at = Some("2026-06-23T01:00:00.000Z".to_owned());
    }

    let report = manager.stop_and_wait_for_cleanup("signal-stop").unwrap();
    assert_eq!(report["wasRunning"], json!(true));
    assert_eq!(report["cleanupStarted"], json!(true));
    assert_eq!(report["cleanupMode"], json!("signal-stop"));
    assert_eq!(report["cleanupReport"]["status"], json!("pass"));
    assert_eq!(
        report["cleanupReport"]["cleanupRuntime"],
        json!("fake-resident-runtime-test-only")
    );
    assert_eq!(
        report["cleanupReport"]["allocatorReclaim"]["reason"],
        json!("stop_runtime")
    );

    let summary = manager.summary();
    assert_eq!(summary["state"], json!("stopped"));
    assert_eq!(summary["cleanup"]["state"], json!("done"));
    assert_eq!(summary["cleanup"]["running"], json!(false));
    assert_eq!(summary["cleanup"]["lastReport"], report["cleanupReport"]);
}

#[test]
fn runtime_signal_stop_waits_for_pending_api_cleanup() {
    let manager = ProductRuntimeManager::new();
    let inner = std::sync::Arc::clone(manager.inner());
    inner.lock().unwrap().cleanup.begin(7, "background-stop");
    let worker = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let mut state = inner.lock().unwrap();
            if state.stop_count > 0 {
                state.cleanup.finish(Some(json!({"status": "pass"})));
                return;
            }
            drop(state);
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
    });
    let report = manager.stop_and_wait_for_cleanup("signal-stop").unwrap();
    worker.join().unwrap();
    assert_eq!(report["wasRunning"], false);
    assert_eq!(report["cleanupStarted"], false);
    assert_eq!(report["cleanupReport"]["status"], "pass");
    assert_eq!(manager.summary()["cleanup"]["running"], false);
}

#[test]
pub(crate) fn product_server_blocks_lifecycle_signals_before_spawning_log_workers() {
    let source = include_str!("../../../../../src/daed_product/cli_commands/server.rs");
    let block_signals = source
        .find("if let Err(err) = block_product_signals()")
        .expect("product server must block lifecycle signals");
    let start_log_runtime = source
        .find("start_product_log_runtime(&options.config_dir, &options.state)")
        .expect("product server must start the product log runtime");

    assert!(
        block_signals < start_log_runtime,
        "all product worker threads must inherit the blocked lifecycle signal mask"
    );
}

#[test]
pub(crate) fn runtime_cleanup_interlock_blocks_failed_cleanup() {
    let manager = ProductRuntimeManager::new();
    {
        let mut inner = manager.inner().lock().unwrap();
        inner.cleanup.begin(7, "background-stop");
        inner.cleanup.finish(Some(json!({
            "status": "fail",
            "loaded_map_cleaned": false,
            "leftovers_after_cleanup": ["iface:dae0"],
            "sys_fs_bpf_dae_mutated": false,
        })));
    }

    let err = manager.ensure_cleanup_allows_start().unwrap_err();
    assert!(err.contains("previous product runtime cleanup failed"));
    assert!(err.contains("iface:dae0"));
}

#[test]
pub(crate) fn active_runtime_allows_reload_while_retired_cleanup_finishes() {
    let manager = ProductRuntimeManager::new();
    {
        let mut inner = manager.inner().lock().unwrap();
        inner.runtime = Some(ProductRuntimeInstance::Fake(FakeProductRuntime {
            started_at: "2026-07-27T12:00:00.000Z".to_owned(),
            tproxy_port: 12345,
        }));
        inner.cleanup.begin(8, "reload-replace");
    }

    manager.ensure_cleanup_allows_start().unwrap();
    assert_eq!(manager.summary()["cleanup"]["running"], json!(true));
}

#[test]
pub(crate) fn retired_runtime_thread_failure_does_not_block_replacement_publication() {
    let manager = ProductRuntimeManager::new();
    {
        let mut inner = manager.inner().lock().unwrap();
        inner.cleanup.begin(8, "reload-replace");
        inner.cleanup.finish(Some(json!({
            "status": "fail",
            "cleanup_step_failed": true,
            "cleanup_steps": [{
                "name": "stop-resident-dataplane-runtime",
                "status": "fail",
                "task_count_timed_out": 1,
                "task_count_detached": 1
            }],
            "loaded_map_cleaned": true,
            "cleanup_command_timed_out": false,
            "leftovers_after_cleanup": [],
            "sys_fs_bpf_dae_mutated": false,
        })));
    }

    manager.ensure_cleanup_allows_start().unwrap();
    let summary = manager.summary();
    let error = summary["cleanup"]["lastError"].as_str().unwrap();
    assert!(error.contains("stop-resident-dataplane-runtime"));
    assert!(error.contains("task_count_timed_out"));
    assert!(error.contains("task_count_detached"));
    assert_eq!(summary["cleanup"]["lastStartBlocker"], Value::Null);
    assert!(!manager.is_running());
}

#[test]
pub(crate) fn owner_cleanup_failure_keeps_bounded_protocol_diagnostics() {
    let manager = ProductRuntimeManager::new();
    let report = json!({
        "status": "fail",
        "cleanup_step_failed": true,
        "cleanup_steps": [{
            "name": "stop-resident-dataplane-runtime",
            "status": "fail",
            "resource_release": {
                "hysteria2Owners": false,
                "tuicOwners": true,
                "juicityOwners": true
            },
            "hysteria2_owners": {
                "registeredKeys": 0,
                "activeOwners": 0,
                "activeLogicalLeases": 0,
                "activeUdpSessions": 0,
                "currentUdpQueuedBytes": 0,
                "activeUdpSessionQuarantine": 0,
                "registryOwnershipReleased": true,
                "endpointDrain": {"requested": 14, "completed": 13, "timedOut": 1},
                "shutdownTimedOut": true,
                "capabilityLedger": {"entries": ["must-not-be-copied"]}
            }
        }],
        "loaded_map_cleaned": true,
        "cleanup_command_timed_out": false,
        "leftovers_after_cleanup": [],
        "sys_fs_bpf_dae_mutated": false,
    });
    {
        let mut inner = manager.inner().lock().unwrap();
        inner.cleanup.begin(10, "reload-replace");
        inner.cleanup.finish(Some(report));
    }

    manager.ensure_cleanup_allows_start().unwrap();
    let summary = manager.summary();
    let error = summary["cleanup"]["lastError"].as_str().unwrap();
    assert!(error.contains("ownerReleaseDetails"));
    assert!(error.contains("registryOwnershipReleased"));
    assert!(error.contains("endpointDrain"));
    assert!(error.contains("\"timedOut\":1"));
    assert!(!error.contains("must-not-be-copied"));
}

#[test]
pub(crate) fn udp_owner_cleanup_failure_keeps_bounded_generation_diagnostics() {
    let manager = ProductRuntimeManager::new();
    let report = json!({
        "status": "fail",
        "cleanup_step_failed": true,
        "cleanup_steps": [{
            "name": "stop-resident-dataplane-runtime",
            "status": "fail",
            "resource_release": {"ownedCleanup": false},
            "owned_cleanup": {
                "owners": {
                    "udp-session-manager": {
                        "status": "fail",
                        "activeSessions": 0,
                        "queuedPayloadReleased": false,
                        "queuedPayloadAdmission": {
                            "generation": 1,
                            "currentBytes": 262,
                            "limitBytes": 1024,
                            "highCardinalityPayload": ["must-not-be-copied"]
                        },
                        "retiredGenerationShutdownFailures": 1,
                        "generations": [{
                            "generationId": 7,
                            "reloadGeneration": 1,
                            "status": "fail",
                            "dnsFastPathDispatcher": {
                                "status": "fail",
                                "completionMode": "incomplete",
                                "unboundedDetail": ["must-not-be-copied"]
                            },
                            "replyDispatcher": {
                                "status": "pass",
                                "completionMode": "forced-bounded",
                                "taskJoined": true
                            }
                        }]
                    }
                }
            }
        }],
        "loaded_map_cleaned": true,
        "cleanup_command_timed_out": false,
        "leftovers_after_cleanup": [],
        "sys_fs_bpf_dae_mutated": false,
    });
    {
        let mut inner = manager.inner().lock().unwrap();
        inner.cleanup.begin(11, "reload-replace");
        inner.cleanup.finish(Some(report));
    }

    manager.ensure_cleanup_allows_start().unwrap();
    let summary = manager.summary();
    let error = summary["cleanup"]["lastError"].as_str().unwrap();
    assert!(error.contains("ownedCleanup"));
    assert!(error.contains("generationId"));
    assert!(error.contains("\"currentBytes\":262"));
    assert!(error.contains("forced-bounded"));
    assert!(!error.contains("must-not-be-copied"));
}

#[test]
pub(crate) fn forced_bounded_cleanup_without_residuals_does_not_latch_interlock() {
    let manager = ProductRuntimeManager::new();
    {
        let mut inner = manager.inner().lock().unwrap();
        inner.cleanup.begin(9, "reload-replace");
        inner.cleanup.finish(Some(json!({
            "status": "pass",
            "cleanup_step_failed": false,
            "cleanup_steps": [{
                "name": "stop-resident-dataplane-runtime",
                "status": "pass",
                "safetyStatus": "pass",
                "graceful": false,
                "completionMode": "forced-bounded",
                "task_count_timed_out": 1,
                "task_count_aborted": 1,
                "task_count_pending": 0,
                "active_tcp_connections_at_shutdown": 0,
                "active_udp_sessions_at_shutdown": 0
            }],
            "loaded_map_cleaned": true,
            "cleanup_command_timed_out": false,
            "leftovers_after_cleanup": [],
            "sys_fs_bpf_dae_mutated": false,
        })));
    }

    manager.ensure_cleanup_allows_start().unwrap();
    let summary = manager.summary();
    assert_eq!(summary["cleanup"]["state"], json!("done"));
    assert_eq!(summary["cleanup"]["lastError"], Value::Null);
}
