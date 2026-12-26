use super::*;

#[test]
fn cancelled_request_guard_releases_active_capacity() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    {
        let _active = ResidentDnsFastPathActiveGuard::new(Arc::clone(&metrics));
        assert_eq!(metrics.snapshot()["dnsFastPathActive"], 1);
    }
    assert_eq!(metrics.snapshot()["dnsFastPathActive"], 0);
    assert_eq!(metrics.snapshot()["dnsFastPathCancelled"], 1);
}

#[tokio::test]
async fn bounded_dispatcher_runs_requests_concurrently_without_exceeding_limit() {
    let (sender, receiver) = mpsc::channel(8);
    for request in 0_u8..8 {
        sender.try_send(request).unwrap();
    }
    drop(sender);
    let (_stop, stop_receiver) = oneshot::channel();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let active = Arc::new(AtomicUsize::new(0));
    let maximum = Arc::new(AtomicUsize::new(0));
    let task_gate = Arc::clone(&gate);
    let task_active = Arc::clone(&active);
    let task_maximum = Arc::clone(&maximum);

    let task = tokio::spawn(run_bounded_dns_futures(
        receiver,
        stop_receiver,
        3,
        move |_| {
            let gate = Arc::clone(&task_gate);
            let active = Arc::clone(&task_active);
            let maximum = Arc::clone(&task_maximum);
            async move {
                let current = active.fetch_add(1, Ordering::Relaxed) + 1;
                maximum.fetch_max(current, Ordering::Relaxed);
                let permit = gate.acquire().await.unwrap();
                permit.forget();
                active.fetch_sub(1, Ordering::Relaxed);
            }
        },
    ));

    time::timeout(Duration::from_secs(1), async {
        while maximum.load(Ordering::Relaxed) < 3 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(maximum.load(Ordering::Relaxed), 3);
    gate.add_permits(8);
    assert_eq!(task.await.unwrap(), 8);
    assert_eq!(active.load(Ordering::Relaxed), 0);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "explicit scheduler microbenchmark"]
async fn dns_dispatcher_scheduler_microbenchmark() {
    const REQUESTS: usize = 50_000;
    const CONCURRENCY: usize = 512;
    const QUEUE_DEPTH: usize = 1_024;

    let dispatcher_elapsed = benchmark_bounded_dispatcher(REQUESTS, CONCURRENCY, QUEUE_DEPTH).await;
    let spawned_elapsed = benchmark_spawn_per_request(REQUESTS, CONCURRENCY).await;
    eprintln!(
        "dns_dispatcher_scheduler_benchmark {}",
        json!({
            "requests": REQUESTS,
            "concurrency": CONCURRENCY,
            "queueDepth": QUEUE_DEPTH,
            "boundedDispatcherNsPerRequest": dispatcher_elapsed.as_nanos() / REQUESTS as u128,
            "spawnPerRequestNsPerRequest": spawned_elapsed.as_nanos() / REQUESTS as u128,
        })
    );
}

async fn benchmark_bounded_dispatcher(
    requests: usize,
    concurrency: usize,
    queue_depth: usize,
) -> Duration {
    let (sender, receiver) = mpsc::channel(queue_depth);
    let (_stop, stop_receiver) = oneshot::channel();
    let actor = tokio::spawn(run_bounded_dns_futures(
        receiver,
        stop_receiver,
        concurrency,
        |_| async {},
    ));
    let started = Instant::now();
    for request in 0..requests {
        sender.send(request).await.unwrap();
    }
    drop(sender);
    assert_eq!(actor.await.unwrap(), requests);
    started.elapsed()
}

async fn benchmark_spawn_per_request(requests: usize, concurrency: usize) -> Duration {
    let permits = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut tasks = tokio::task::JoinSet::new();
    let started = Instant::now();
    for _ in 0..requests {
        let permit = Arc::clone(&permits).acquire_owned().await.unwrap();
        tasks.spawn(async move {
            drop(permit);
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    started.elapsed()
}
