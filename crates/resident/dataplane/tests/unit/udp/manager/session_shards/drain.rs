use super::*;

impl ResidentUdpGenerationRuntime {
    pub(in crate::udp::manager) async fn shutdown(self) -> Value {
        self.shutdown_on(std::future::pending()).await
    }
}

#[tokio::test]
async fn pool_deadline_reaches_a_blocked_actor_before_the_shard_is_aborted() {
    check_pool_stop(false).await;
}

#[tokio::test]
async fn pool_deadline_reaches_a_partition_already_draining_after_reload() {
    check_pool_stop(true).await;
}

async fn check_pool_stop(retire_first: bool) {
    let mut fixture = crate::generation_tests::Fixture::new();
    let registry = Arc::new(GenerationRegistry::new(
        fixture.coordinator.clone(),
        fixture.owner.event_file(),
        fixture.owner.event_lock(),
        Arc::default(),
        Arc::new(ResidentUdpSessionAdmission::new(None)),
        Arc::default(),
    ));
    let active = registry.coordinator.load();
    let mut partition = registry.attach(&active).unwrap();
    let actor_stop = partition.sessions.context.actor_stop.clone();
    partition.runtime_config.shutdown_timeout = Duration::from_secs(30);
    partition
        .sessions
        .drivers
        .tasks
        .spawn(std::future::pending());
    let (sender, receiver) = mpsc::channel(1);
    let (stop, stop_rx) = oneshot::channel();
    let (maintenance, changes) = tokio::sync::watch::channel(());
    let task = tokio::spawn(run_resident_udp_session_shard(
        receiver,
        stop_rx,
        registry.clone(),
        changes,
        UdpGenerationPins::default(),
        HashMap::from([(active.id.get(), partition)]),
    ));
    let pool = ResidentUdpSessionShardPool {
        handle: ResidentUdpSessionShardHandle {
            senders: Arc::new(vec![sender]),
            closing: Arc::new(AtomicBool::new(false)),
            metrics: active.physical.metrics.clone(),
            event_file: fixture.owner.event_file(),
            event_lock: fixture.owner.event_lock(),
        },
        maintenance,
        stops: vec![stop],
        tasks: vec![task],
    };
    if retire_first {
        let next = fixture.next();
        fixture.coordinator.publish(next.token(), next);
        pool.maintain();
        time::timeout(Duration::from_secs(2), async {
            while !actor_stop.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("retired partition did not begin draining");
    }
    let deadline =
        time::Instant::now() + RESIDENT_RUNTIME_FORCED_TASK_JOIN_GRACE + Duration::from_millis(20);
    let report = pool.shutdown(deadline).await;
    let owner = registry.take_all().remove(&active.id.get()).unwrap();
    let cleanup = owner.shutdown().await.into_report();
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
    assert_eq!(report["timedOut"], 0, "{report}");
    assert_eq!(report["joined"], 1);
    assert_eq!(
        active.physical.metrics.snapshot()["udpSessionShutdownDeadlineHits"],
        1
    );
    assert_eq!(cleanup["sessionShards"]["joined"], 0);
    assert_eq!(cleanup["sessionShards"]["status"], "fail");
}
