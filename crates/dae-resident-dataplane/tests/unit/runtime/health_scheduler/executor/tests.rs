use super::*;

#[cfg(target_os = "linux")]
static HEALTH_RUNTIME_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn health_runtime_workers_follow_cpu_and_static_work_bounds() {
    let single = ResidentHealthRuntimeConfig::from_parallelism(1, 128, 8, 1_024);
    assert_eq!(single.executor, ResidentHealthExecutor::CurrentThread);
    assert_eq!(single.worker_threads, 1);
    assert_eq!(single.owner_threads, 0);
    assert_eq!(single.max_blocking_threads, 1);

    let small = ResidentHealthRuntimeConfig::from_parallelism(8, 1, 1, 1);
    assert_eq!(small.executor, ResidentHealthExecutor::CurrentThread);
    assert_eq!(small.worker_threads, 1);

    let disabled = ResidentHealthRuntimeConfig::from_parallelism(64, 0, 128, 0);
    assert_eq!(disabled.executor, ResidentHealthExecutor::CurrentThread);
    assert_eq!(disabled.worker_threads, 1);

    let bounded = ResidentHealthRuntimeConfig::from_parallelism(64, 128, 8, 1_024);
    assert_eq!(bounded.executor, ResidentHealthExecutor::MultiThread);
    assert_eq!(bounded.worker_threads, RESIDENT_HEALTH_RUNTIME_WORKERS_MAX);
    assert_eq!(bounded.owner_threads, 1);
    assert_eq!(
        bounded.max_blocking_threads,
        RESIDENT_HEALTH_RUNTIME_BLOCKING_THREADS_MAX
    );
}

#[test]
fn health_runtime_detection_honors_the_live_host_parallelism() {
    let available = std::thread::available_parallelism()
        .map(|parallelism| parallelism.get())
        .unwrap_or(1)
        .max(1);
    let detected = ResidentHealthRuntimeConfig::detect(128, 8, 1_024);
    assert_eq!(
        detected.worker_threads,
        available.min(RESIDENT_HEALTH_RUNTIME_WORKERS_MAX)
    );
    assert_eq!(
        detected.max_blocking_threads,
        available.min(RESIDENT_HEALTH_RUNTIME_BLOCKING_THREADS_MAX)
    );
}

#[test]
fn health_runtime_builds_current_and_multi_thread_executors() {
    #[cfg(target_os = "linux")]
    let _guard = HEALTH_RUNTIME_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let current = ResidentHealthRuntimeConfig::from_parallelism(1, 4, 4, 16);
    let runtime = build_resident_health_runtime(current).unwrap();
    assert_eq!(runtime.block_on(async { 3 }), 3);
    drop(runtime);

    let multi = ResidentHealthRuntimeConfig::from_parallelism(4, 4, 4, 16);
    let runtime = build_resident_health_runtime(multi).unwrap();
    let result = runtime.block_on(async { tokio::spawn(async { 7 }).await.unwrap() });
    assert_eq!(result, 7);
}

#[cfg(target_os = "linux")]
#[test]
fn health_runtime_worker_and_blocking_thread_counts_match_detected_bounds() {
    let _guard = HEALTH_RUNTIME_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let config = ResidentHealthRuntimeConfig::from_parallelism(64, 128, 8, 1_024);
    let runtime = build_resident_health_runtime(config).unwrap();
    let active = Arc::new(AtomicUsize::new(0));
    let maximum_active = Arc::new(AtomicUsize::new(0));
    runtime.block_on(async {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let active = Arc::clone(&active);
            let maximum_active = Arc::clone(&maximum_active);
            tasks.spawn_blocking(move || {
                let current = active.fetch_add(1, Ordering::Relaxed).saturating_add(1);
                maximum_active.fetch_max(current, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(20));
                active.fetch_sub(1, Ordering::Relaxed);
            });
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    });
    assert_eq!(
        maximum_active.load(Ordering::Relaxed),
        config.max_blocking_threads
    );

    let mut runtime_threads = 0_usize;
    for entry in std::fs::read_dir("/proc/self/task").unwrap().flatten() {
        let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        if comm.trim().starts_with("resident-health") {
            runtime_threads = runtime_threads.saturating_add(1);
        }
    }
    assert_eq!(
        runtime_threads,
        config
            .worker_threads
            .saturating_add(config.max_blocking_threads)
    );
}
