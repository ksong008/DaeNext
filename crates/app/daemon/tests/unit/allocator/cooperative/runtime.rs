use super::*;

fn test_runtime() -> (AllocatorRuntimeReclaimHooks, tokio::runtime::Runtime) {
    test_runtime_with_workers(AllocatorWorkerKind::ResidentData, 1)
}

fn test_runtime_with_workers(
    kind: AllocatorWorkerKind,
    worker_threads: usize,
) -> (AllocatorRuntimeReclaimHooks, tokio::runtime::Runtime) {
    let hooks = AllocatorRuntimeReclaimHooks::new(kind, worker_threads);
    let start = hooks.clone();
    let stop = hooks.clone();
    let park = hooks.clone();
    let unpark = hooks.clone();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(worker_threads)
        .on_thread_start(move || start.thread_start())
        .on_thread_stop(move || stop.thread_stop())
        .on_thread_park(move || park.thread_park())
        .on_thread_unpark(move || unpark.thread_poll())
        .enable_all()
        .build()
        .unwrap();
    hooks.activate(runtime.handle().clone());
    let initialize = hooks.clone();
    runtime.block_on(async {
        tokio::spawn(async move { initialize.thread_poll() })
            .await
            .unwrap();
    });
    (hooks, runtime)
}

#[test]
fn parked_scheduler_cache_is_disabled_and_restores_the_previous_setting() {
    std::thread::spawn(|| {
        for kind in [
            AllocatorWorkerKind::ProductControl,
            AllocatorWorkerKind::ControlAux,
        ] {
            let hooks = AllocatorRuntimeReclaimHooks::new(kind, 1);
            hooks.thread_start();
            for enabled in [true, false] {
                mallctl::write_bool(b"thread.tcache.enabled\0", enabled).unwrap();
                hooks.thread_park();
                assert!(!mallctl::read_bool(b"thread.tcache.enabled\0").unwrap());
                hooks.thread_poll();
                assert_eq!(
                    mallctl::read_bool(b"thread.tcache.enabled\0").unwrap(),
                    enabled
                );
            }
            hooks.thread_stop();
        }
    })
    .join()
    .unwrap();
}

#[test]
fn parked_scheduler_workers_satisfy_reclaim_without_each_running_a_probe_task() {
    for kind in [
        AllocatorWorkerKind::ProductControl,
        AllocatorWorkerKind::ControlAux,
    ] {
        let (hooks, runtime) = test_runtime_with_workers(kind, 4);
        let deadline = Instant::now() + Duration::from_secs(3);
        let all_parked = loop {
            let parked = hooks
                .state
                .workers
                .lock()
                .unwrap()
                .iter()
                .filter_map(Weak::upgrade)
                .filter(|worker| worker.parked_cache_empty.load(Ordering::Acquire))
                .count();
            if parked == 4 || Instant::now() >= deadline {
                break parked == 4;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        let epoch = worker_reclaim()
            .desired_epoch
            .fetch_add(1, Ordering::AcqRel)
            + 1;
        // No probe tasks are submitted: all four caches were flushed before park.
        let all_acknowledged = hooks
            .state
            .workers
            .lock()
            .unwrap()
            .iter()
            .filter_map(Weak::upgrade)
            .all(|worker| worker.acknowledged(epoch));
        let resumed = hooks.clone();
        let clears_parked = runtime.block_on(async {
            tokio::spawn(async move {
                resumed.thread_poll();
                RUNTIME_WORKER.with(|slot| {
                    !slot
                        .borrow()
                        .as_ref()
                        .unwrap()
                        .parked_cache_empty
                        .load(Ordering::Acquire)
                })
            })
            .await
            .unwrap()
        });
        hooks.deactivate();
        runtime.shutdown_timeout(Duration::from_secs(1));
        assert!(all_parked, "scheduler workers did not publish empty caches");
        assert!(
            all_acknowledged,
            "parked workers required a scheduling probe"
        );
        assert!(
            clears_parked,
            "running worker retained its parked cache state"
        );
    }
}

#[test]
fn missing_worker_ack_does_not_block_runtime_or_count_duplicate_tasks() {
    let (hooks, runtime) = test_runtime();
    let missing = Arc::new(AllocatorWorkerState::new(
        AllocatorWorkerKind::ResidentData,
        0,
    ));
    hooks
        .state
        .workers
        .lock()
        .unwrap()
        .push(Arc::downgrade(&missing));
    worker_reclaim()
        .desired_epoch
        .fetch_add(1, Ordering::AcqRel);
    let state = Arc::clone(&hooks.state);
    let coordinator = std::thread::spawn(move || {
        flush_runtime_workers(&state, false, Instant::now() + Duration::from_millis(500))
    });
    let (done, received) = std::sync::mpsc::channel();
    runtime.spawn(async move {
        for _ in 0..32 {
            poll_runtime_worker();
            tokio::task::yield_now().await;
        }
        done.send(()).unwrap();
    });
    let responsive = received.recv_timeout(Duration::from_millis(250)).is_ok();
    let report = coordinator.join().unwrap();
    assert!(responsive, "a missing peer stalled data-plane work");
    assert_eq!(report.expected, 2);
    assert_eq!(
        report.acknowledged, 1,
        "duplicate tasks must not acknowledge another OS thread"
    );
    // A late acknowledgment cannot mutate a completed report or satisfy a
    // later request until the actual worker flushes that later epoch.
    missing.poll(worker_reclaim());
    worker_reclaim()
        .desired_epoch
        .fetch_add(1, Ordering::AcqRel);
    assert!(
        missing.acknowledged_epoch.load(Ordering::Acquire)
            < worker_reclaim().desired_epoch.load(Ordering::Acquire)
    );
    hooks.deactivate();
    runtime.shutdown_timeout(Duration::from_secs(1));
}

#[test]
fn unregistered_scheduler_worker_is_reported_as_partial() {
    let hooks = AllocatorRuntimeReclaimHooks::new(AllocatorWorkerKind::ResidentData, 1);
    worker_reclaim()
        .desired_epoch
        .fetch_add(1, Ordering::AcqRel);
    let report = flush_runtime_workers(&hooks.state, false, Instant::now());
    assert_eq!(report.expected, 1);
    assert_eq!(report.acknowledged, 0);
}

#[test]
fn idle_blocking_pool_thread_is_not_a_flush_participant() {
    let (hooks, runtime) = test_runtime();
    runtime.block_on(async {
        tokio::task::spawn_blocking(|| {}).await.unwrap();
    });
    assert_eq!(hooks.state.registered_worker_count(), 1);
    worker_reclaim()
        .desired_epoch
        .fetch_add(1, Ordering::AcqRel);
    let report = flush_runtime_workers(
        &hooks.state,
        false,
        Instant::now() + Duration::from_millis(500),
    );
    assert_eq!(report.expected, 1);
    assert_eq!(report.acknowledged, 1);
    hooks.deactivate();
    runtime.shutdown_timeout(Duration::from_secs(1));
}

#[test]
fn coordinator_on_scheduler_releases_capacity_while_waiting_for_direct_worker() {
    let (hooks, runtime) = test_runtime();
    let missing = Arc::new(AllocatorWorkerState::new(AllocatorWorkerKind::Http, 0));
    worker_reclaim()
        .workers
        .lock()
        .unwrap()
        .push(Arc::downgrade(&missing));
    let (started, receive_start) = std::sync::mpsc::channel();
    let coordinator = runtime.spawn(async move {
        started.send(()).unwrap();
        allocator_flush_registered_worker_caches()
    });
    receive_start.recv_timeout(Duration::from_secs(1)).unwrap();
    let (done, received) = std::sync::mpsc::channel();
    runtime.spawn(async move { done.send(()).unwrap() });
    let responsive = received.recv_timeout(Duration::from_millis(250)).is_ok();
    let (complete, report) = runtime.block_on(coordinator).unwrap();
    assert!(
        responsive,
        "coordinator held scheduler capacity while waiting"
    );
    assert!(
        !complete,
        "an absent direct worker must leave a partial report"
    );
    assert_eq!(report["acknowledgedByClass"]["http"], 0);
    assert!(
        report["acknowledgedByClass"]["resident-data"]
            .as_u64()
            .unwrap()
            >= 1
    );
    hooks.deactivate();
    runtime.shutdown_timeout(Duration::from_secs(1));
}

#[test]
fn idle_data_workers_acknowledge_each_epoch_on_their_own_threads() {
    if !crate::tests::in_isolated_process() {
        return;
    }
    let (hooks, runtime) = test_runtime_with_workers(AllocatorWorkerKind::ResidentData, 4);
    let deadline = Instant::now() + Duration::from_secs(3);
    while hooks.state.registered_worker_count() < 4 {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    for _ in 0..8 {
        let epoch = worker_reclaim()
            .desired_epoch
            .fetch_add(1, Ordering::AcqRel)
            + 1;
        let report =
            flush_runtime_workers(&hooks.state, false, Instant::now() + Duration::from_secs(1));
        assert_eq!(
            (report.expected, report.acknowledged, report.failures),
            (4, 4, 0)
        );
        assert!(
            hooks
                .state
                .workers
                .lock()
                .unwrap()
                .iter()
                .filter_map(Weak::upgrade)
                .all(|w| w.acknowledged_epoch.load(Ordering::Acquire) >= epoch
                    && !w.parked_cache_empty.load(Ordering::Acquire))
        );
    }
    hooks.deactivate();
    runtime.shutdown_timeout(Duration::from_secs(1));
}
