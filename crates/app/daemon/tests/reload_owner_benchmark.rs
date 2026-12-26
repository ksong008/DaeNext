use serde_json::Value;

#[test]
fn reload_owner_benchmark_records_bounded_metrics() {
    let root = std::env::temp_dir().join(format!(
        "dae-reload-owner-benchmark-daemon-test-{}",
        std::process::id()
    ));
    let report = dae_daemon::reload_owner_benchmark_report(&root, 2).unwrap();
    assert!(
        report["bounded_production_equivalent_benchmark_harness_executed"]
            .as_bool()
            .unwrap()
    );
    assert_eq!(report["iterations"].as_u64().unwrap(), 2);
    let iterations = report["iteration_reports"].as_array().unwrap();
    assert_eq!(iterations.len(), 2);
    let mut successes = 0;
    for iteration in iterations {
        if iteration["passed"] == true {
            successes += 1;
            assert!(iteration["smoke_error"].is_null());
            assert_eq!(iteration["listener_reuse_sequence_smoke_passed"], true);
            assert_eq!(iteration["current_preserved_on_failure"], true);
        } else {
            assert!(iteration["smoke_error"].is_string());
        }
    }
    assert_eq!(report["pass_count"], successes);
    assert_eq!(report["fail_count"], 2 - successes);
    assert_eq!(
        report["reload_owner_handoff_benchmark_recorded"],
        successes == 2
    );
    assert!(report["total_elapsed_ns"].as_u64().unwrap() > 0);
    assert!(
        report["bounded_benchmark_executable_now"]
            .as_bool()
            .unwrap()
    );
    assert!(
        !report["native_daemon_benchmark_recorded"]
            .as_bool()
            .unwrap()
    );
    assert!(!report["production_admission_allowed"].as_bool().unwrap());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn daemon_runner_reload_owner_benchmark_command_outputs_json() {
    let root = std::env::temp_dir().join(format!(
        "dae-reload-owner-benchmark-runner-test-{}",
        std::process::id()
    ));
    let output = dae_daemon::run_with_args_and_version(
        [
            "reload-owner-benchmark".to_owned(),
            "--root".to_owned(),
            root.display().to_string(),
            "--iterations".to_owned(),
            "2".to_owned(),
        ],
        "test-version",
    );
    assert_eq!(output.exit_code, 0, "{}", output.stderr);
    assert_eq!(output.stderr, "");
    let json: Value = serde_json::from_str(&output.stdout).unwrap();
    assert_eq!(json["iterations"].as_u64().unwrap(), 2);
    assert!(
        json["benchmark_artifact_summary_recorded"]
            .as_bool()
            .unwrap()
    );
    assert!(!json["true_rust_native_daemon_admitted"].as_bool().unwrap());
    let _ = std::fs::remove_dir_all(root);
}
