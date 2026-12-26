use serde_json::Value;

#[test]
fn reload_owner_handoff_smoke_is_environment_aware() {
    let root = std::env::temp_dir().join(format!(
        "dae-reload-owner-handoff-daemon-test-{}",
        std::process::id()
    ));
    let report = dae_daemon::reload_owner_handoff_smoke_report(&root).unwrap();
    assert!(
        report["reload_owner_handoff_harness_available"]
            .as_bool()
            .unwrap()
    );
    assert!(report["restore_blocker_recorded"].as_bool().unwrap());
    assert_eq!(report["evidence_scope"], "private-loopback-sockmap");
    assert!(
        report["reload_scoped_cleanup_smoke_passed"]
            .as_bool()
            .unwrap()
    );
    if report["non_production_daemon_reload_owner_transfer_smoke_passed"]
        .as_bool()
        .unwrap()
    {
        assert!(
            report["reload_current_swap_smoke_passed"]
                .as_bool()
                .unwrap()
        );
        assert!(report["old_owner_close_smoke_passed"].as_bool().unwrap());
        assert_eq!(
            report["reload_owner_handoff"]["keys_updated"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
        assert_eq!(report["reload_owner_handoff"]["ready_key"], 4);
        assert_eq!(report["listener_reuse_sequence_smoke_passed"], true);
        assert_eq!(
            report["restore_blocker"]["current_preserved_on_failure"],
            true
        );
        let evidence = &report["reload_owner_handoff"];
        let sequence = &report["reload_sequence"];
        match evidence["loopback_mode"].as_str() {
            Some("dual-stack") => {
                assert!(evidence["ipv6_loopback_errno"].is_null());
                assert_eq!(sequence[1], "write-listen-socket-map-key-1-tcp6-fd");
                assert_eq!(sequence[3], "write-listen-socket-map-key-3-udp6-fd");
            }
            Some("ipv4-only") => {
                assert!(evidence["ipv6_loopback_errno"].is_number());
                assert_eq!(
                    sequence[1],
                    "write-listen-socket-map-key-1-tcp4-fallback-fd"
                );
                assert_eq!(
                    sequence[3],
                    "write-listen-socket-map-key-3-udp4-fallback-fd"
                );
            }
            mode => panic!("unexpected loopback mode: {mode:?}"),
        }
        assert_eq!(
            report["reload_sequence"][2],
            "write-listen-socket-map-key-2-udp4-fd"
        );
    } else {
        assert!(report["smoke_error"].as_str().is_some());
        if report["listen_socket_map_key_handoff_smoke_passed"] == false {
            assert_eq!(report["current_owner_after"], "unavailable");
            assert_eq!(report["old_owner_close_smoke_passed"], false);
            assert_eq!(report["reload_current_swap_smoke_passed"], false);
            assert_eq!(report["listener_reuse_sequence_smoke_passed"], false);
            assert_eq!(
                report["restore_blocker"]["current_preserved_on_failure"],
                false
            );
            assert!(report["restore_sequence"].as_array().unwrap().is_empty());
        }
    }
    assert!(!report["production_listener_bound"].as_bool().unwrap());
    assert!(
        !report["production_tc_attach_smoke_passed"]
            .as_bool()
            .unwrap()
    );
    assert!(!report["production_admission_allowed"].as_bool().unwrap());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn daemon_runner_reload_owner_handoff_command_outputs_json() {
    let root = std::env::temp_dir().join(format!(
        "dae-reload-owner-handoff-runner-test-{}",
        std::process::id()
    ));
    let output = dae_daemon::run_with_args_and_version(
        [
            "reload-owner-handoff-smoke".to_owned(),
            "--root".to_owned(),
            root.display().to_string(),
        ],
        "test-version",
    );
    assert_eq!(output.exit_code, 0, "{}", output.stderr);
    assert_eq!(output.stderr, "");
    let json: Value = serde_json::from_str(&output.stdout).unwrap();
    assert!(
        json["reload_owner_handoff_harness_available"]
            .as_bool()
            .unwrap()
    );
    assert!(json["restore_blocker_recorded"].as_bool().unwrap());
    assert!(!json["true_rust_native_daemon_admitted"].as_bool().unwrap());
    let _ = std::fs::remove_dir_all(root);
}
