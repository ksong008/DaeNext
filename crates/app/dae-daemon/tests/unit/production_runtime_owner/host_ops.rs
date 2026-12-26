use super::{HOST_COMMAND_STREAM_LIMIT, HostOpKind, HostOpSpec, HostOps};

#[test]
fn classifies_host_operation_kind() {
    assert_eq!(
        HostOpSpec::new("ip", ["netns", "add", "daens"]).kind(),
        HostOpKind::Netns
    );
    assert_eq!(
        HostOpSpec::new("tc", ["filter", "add", "dev", "dae0", "ingress", "bpf"]).kind(),
        HostOpKind::Ebpf
    );
    assert_eq!(
        HostOpSpec::new("sysctl", ["-w", "net.ipv4.ip_forward=1"]).kind(),
        HostOpKind::Sysctl
    );
    assert_eq!(
        HostOpSpec::new("cat", ["/sys/class/net/dae0/ifindex"]).kind(),
        HostOpKind::Filesystem
    );
}

#[test]
fn step_json_preserves_legacy_fields_and_adds_timing() {
    let value = HostOps::observe(HostOpSpec::new(
        "__dae_missing_host_op_command_for_json_shape_test__",
        ["--noop"],
    ))
    .to_step_json();
    let object = value.as_object().expect("legacy step json must be object");
    for key in [
        "args",
        "exit_code",
        "name",
        "program",
        "status",
        "stderr",
        "stdout",
    ] {
        assert!(object.contains_key(key), "missing legacy key {key}");
    }
    for key in [
        "started_at_unix_ms",
        "finished_at_unix_ms",
        "elapsed_ms",
        "timeout_ms",
    ] {
        assert!(object.get(key).and_then(|value| value.as_u64()).is_some());
    }
    assert_eq!(value["timed_out"], false);
    assert!(value["name"].is_null());
    assert_eq!(value["status"], "fail");
    assert_eq!(
        value["program"],
        "__dae_missing_host_op_command_for_json_shape_test__"
    );
}

#[test]
fn command_timeout_marks_step_failed_without_waiting_for_process_exit() {
    let value = HostOps::run_command_backend_with_timeout(
        None,
        HostOpSpec::new("sh", ["-c", "sleep 1"]),
        std::time::Duration::from_millis(20),
    )
    .to_step_json();

    assert_eq!(value["status"], "fail");
    assert_eq!(value["timed_out"], true);
    assert_eq!(value["timeout_ms"], 20);
    assert!(value["stderr"].as_str().unwrap().contains("timed out"));
}

#[test]
fn command_timeout_kills_descendants_holding_output_pipes() {
    let started = std::time::Instant::now();
    let value = HostOps::run_command_backend_with_timeout(
        None,
        HostOpSpec::new("sh", ["-c", "sleep 5 & wait"]),
        std::time::Duration::from_millis(20),
    )
    .to_step_json();

    assert_eq!(value["timed_out"], true);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "timeout waited for a descendant to close inherited pipes"
    );
}

#[test]
fn large_output_is_captured_without_false_timeout() {
    // Each stream exceeds the 64 KiB pipe capacity; without concurrent
    // pipe draining the child would block on write and be misreported
    // as a timeout with its output lost.
    let value = HostOps::run_command_backend_with_timeout(
        None,
        HostOpSpec::new(
            "sh",
            ["-c", "head -c 262144 /dev/zero | tr '\\0' 'A'; head -c 262144 /dev/zero | tr '\\0' 'B' >&2"],
        ),
        std::time::Duration::from_secs(10),
    )
    .to_step_json();

    assert_eq!(value["status"], "pass");
    assert_eq!(value["timed_out"], false);
    assert_eq!(value["stdout"].as_str().unwrap().len(), 262_144);
    assert!(value["stdout"].as_str().unwrap().chars().all(|c| c == 'A'));
    assert_eq!(value["stderr"].as_str().unwrap().len(), 262_144);
    assert!(value["stderr"].as_str().unwrap().chars().all(|c| c == 'B'));
}

#[test]
fn command_output_is_drained_but_retained_within_limit() {
    let value = HostOps::run_command_backend_with_timeout(
        None,
        HostOpSpec::new("sh", ["-c", "head -c 2097152 /dev/zero | tr '\\0' 'A'"]),
        std::time::Duration::from_secs(10),
    )
    .to_step_json();

    assert_eq!(value["status"], "pass");
    assert_eq!(value["timed_out"], false);
    let stdout = value["stdout"].as_str().unwrap();
    assert_eq!(stdout.len(), HOST_COMMAND_STREAM_LIMIT);
    assert!(stdout.ends_with("\n...[output truncated]"));
}
