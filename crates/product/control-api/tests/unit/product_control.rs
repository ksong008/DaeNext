use super::*;

#[test]
fn bounded_control_runtime_executes_and_reports_fixed_resources() {
    let runtime = ProductControlRuntime::start(ProductControlRuntimeConfig::for_test()).unwrap();
    let result = runtime
        .execute(
            ProductControlTaskKind::DirectHttp,
            Duration::from_secs(1),
            |_| async { 7_u64 },
        )
        .unwrap();
    assert_eq!(result, 7);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot["resources"]["workerThreads"], json!(1));
    assert_eq!(snapshot["submittedTotal"], json!(1));
    assert_eq!(snapshot["completedTotal"], json!(1));
    assert_eq!(snapshot["activeTasks"], json!(0));
    assert_eq!(snapshot["queuedTasks"], json!(0));
    assert_eq!(snapshot["shutdownState"], "running");
    let startup_fields = runtime.startup_fields();
    assert_eq!(
        startup_fields
            .get("controlRuntimeWorkers")
            .map(String::as_str),
        Some("1")
    );
    assert_eq!(
        startup_fields
            .get("controlRuntimeProxyHttpAdmission")
            .map(String::as_str),
        Some("1")
    );
    let shutdown = runtime.shutdown().unwrap();
    assert_eq!(shutdown["status"], "stopped");
    assert_eq!(runtime.snapshot()["shutdownState"], "stopped");
}

#[test]
fn completed_result_releases_admission_before_the_caller_resumes() {
    let runtime = ProductControlRuntime::start(ProductControlRuntimeConfig::for_test()).unwrap();
    for expected in 0_u64..1_000 {
        let result = runtime
            .execute(
                ProductControlTaskKind::DirectHttp,
                Duration::from_secs(1),
                move |_| async move { expected },
            )
            .unwrap();
        assert_eq!(result, expected);
    }
    assert_eq!(runtime.snapshot()["rejectedTotal"], json!(0));
    runtime.shutdown().unwrap();
}

#[test]
fn lifecycle_work_waits_for_completion_without_an_artificial_deadline() {
    let runtime = ProductControlRuntime::start(ProductControlRuntimeConfig::for_test()).unwrap();
    let result = runtime
        .execute_to_completion(ProductControlTaskKind::RuntimeLifecycle, |_| async {
            11_u64
        })
        .unwrap();

    assert_eq!(result, 11);
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot["activeByClass"]["runtimeLifecycle"], json!(0));
    assert_eq!(snapshot["completedTotal"], json!(1));
    runtime.shutdown().unwrap();
}

#[test]
fn submitted_work_completes_without_blocking_the_caller() {
    let runtime = ProductControlRuntime::start(ProductControlRuntimeConfig::for_test()).unwrap();
    let (release_sender, release_receiver) = std::sync::mpsc::sync_channel(1);
    let (finished_sender, finished_receiver) = std::sync::mpsc::sync_channel(1);

    runtime
        .submit(
            ProductControlTaskKind::RuntimeLifecycle,
            move |_| async move {
                release_receiver.recv().unwrap();
                finished_sender.send(()).unwrap();
            },
        )
        .unwrap();

    assert!(finished_receiver.try_recv().is_err());
    release_sender.send(()).unwrap();
    finished_receiver
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    while runtime.snapshot()["activeTasks"].as_u64() != Some(0) && Instant::now() < deadline {
        thread::yield_now();
    }
    assert_eq!(
        runtime.snapshot()["activeByClass"]["runtimeLifecycle"],
        json!(0)
    );
    runtime.shutdown().unwrap();
}

#[test]
fn caller_timeout_requests_cooperative_task_cancellation() {
    let runtime = ProductControlRuntime::start(ProductControlRuntimeConfig::for_test()).unwrap();
    let result = runtime.execute(
        ProductControlTaskKind::Dns,
        Duration::from_millis(20),
        |cancellation| async move {
            cancellation.cancelled().await;
            9_u64
        },
    );
    assert_eq!(result, Err(ProductControlExecutionError::TimedOut));
    let deadline = Instant::now() + Duration::from_secs(1);
    while runtime.snapshot()["activeTasks"].as_u64() != Some(0) && Instant::now() < deadline {
        thread::yield_now();
    }
    let snapshot = runtime.snapshot();
    assert_eq!(snapshot["timedOutTotal"], json!(1));
    assert_eq!(snapshot["activeTasks"], json!(0));
    assert_eq!(snapshot["activeByClass"]["dns"], json!(0));
    runtime.shutdown().unwrap();
}

#[test]
fn operation_admission_rejects_excess_work_without_growing_a_waiter_queue() {
    let runtime = ProductControlRuntime::start(ProductControlRuntimeConfig::for_test()).unwrap();
    let first_runtime = Arc::clone(&runtime);
    let first = thread::spawn(move || {
        first_runtime.execute(
            ProductControlTaskKind::ProxyHttp,
            Duration::from_secs(1),
            |cancellation| async move {
                cancellation.cancelled().await;
            },
        )
    });
    let deadline = Instant::now() + Duration::from_secs(1);
    while runtime.snapshot()["activeTasks"].as_u64() != Some(1) && Instant::now() < deadline {
        thread::yield_now();
    }
    let second = runtime.execute(
        ProductControlTaskKind::ProxyHttp,
        Duration::from_millis(20),
        |_| async {},
    );
    assert_eq!(second, Err(ProductControlExecutionError::Busy));
    runtime.stop.request();
    assert_eq!(first.join().unwrap(), Ok(()));
    runtime.shutdown().unwrap();
}

#[test]
fn explicit_shutdown_rejects_new_control_work() {
    let runtime = ProductControlRuntime::start(ProductControlRuntimeConfig::for_test()).unwrap();
    runtime.shutdown().unwrap();
    let result = runtime.execute(
        ProductControlTaskKind::Dns,
        Duration::from_millis(20),
        |_| async { 1_u64 },
    );
    assert_eq!(result, Err(ProductControlExecutionError::Unavailable));
}

impl ProductControlRuntime {
    pub fn start_for_test() -> io::Result<Arc<Self>> {
        Self::start(ProductControlRuntimeConfig::for_test())
    }
}

#[test]
fn dns_write_checks_wrapped_and_unwrapped_bootstrap_before_persistence() {
    use crate::sections::validate_dns_write;
    let upstream = "upstream { secure: 'https://dns.example/dns-query' }";
    for raw in [upstream.to_owned(), format!("dns {{ {upstream} }}")] {
        assert!(
            validate_dns_write(&raw)
                .unwrap_err()
                .contains("dns.bootstrap")
        );
    }
    validate_dns_write(&format!("bootstrap: '1.1.1.1:53'\n{upstream}")).unwrap();
    validate_dns_write(&format!("dns {{ bootstrap: '[::1]:5300' {upstream} }}")).unwrap();
    validate_dns_write("upstream { local: 'udp://192.0.2.53:53' }").unwrap();
    validate_dns_write("").unwrap();
    assert!(validate_dns_write("bootstrap: 'resolver.test:53'").is_err());
}
