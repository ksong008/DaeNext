use super::*;

#[test]
fn resident_health_initial_jitter_is_stable_and_bounded() {
    let interval = Duration::from_secs(30);
    let first = resident_health_initial_jitter("proxy", 3, interval);
    let second = resident_health_initial_jitter("proxy", 3, interval);
    assert_eq!(first, second);
    assert!(first <= RESIDENT_HEALTH_INITIAL_JITTER_CEILING);
    assert!(first <= interval / 4);
}

#[test]
fn resident_health_initial_jitter_is_disabled_for_zero_interval() {
    assert_eq!(
        resident_health_initial_jitter("proxy", 3, Duration::ZERO),
        Duration::ZERO
    );
}

#[test]
fn health_resuscitation_admission_is_bounded_and_observable() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let (handle, receiver) =
        resident_health_resuscitation_channel_with_depth(1, Arc::clone(&metrics));

    handle.trigger(1, NetworkType::DATA_UDP4);
    handle.trigger(1, NetworkType::DATA_UDP4);
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["healthResuscitationQueued"], 1);
    assert_eq!(snapshot["healthResuscitationQueueFull"], 1);
    assert_eq!(snapshot["healthResuscitationDisconnected"], 0);

    drop(receiver);
    handle.trigger(1, NetworkType::DATA_UDP4);
    assert_eq!(metrics.snapshot()["healthResuscitationDisconnected"], 1);
}

#[test]
fn health_scheduler_reports_one_runtime_for_many_groups() {
    let runtime_config = ResidentHealthRuntimeConfig::from_parallelism(64, 128, 8, 1_024);
    let report = resident_health_scheduler_value(128, 8, 8, runtime_config);
    assert_eq!(report["runtimeInstances"], 1);
    assert_eq!(report["osThreadCount"], 5);
    assert_eq!(report["maximumOsThreadCount"], 9);
    assert_eq!(report["runtime"]["workerThreads"], 4);
    assert_eq!(report["runtime"]["maximumBlockingThreads"], 4);
    assert_eq!(report["scheduledGroupCount"], 128);
    assert_eq!(report["scheduledTasks"], 128);
    assert_eq!(report["perGroupCandidateConcurrency"], 8);
    assert_eq!(
        report["resuscitationQueueDepth"],
        RESIDENT_HEALTH_RESUSCITATION_QUEUE_DEPTH
    );
}

#[test]
fn health_scheduler_retains_shared_group_arcs_and_stops_without_a_round() {
    let config = parse_test_config(
        r#"
        global {
            lan_interface: daerust0
        }
        node {
            node_a: 'socks5://127.0.0.1:1080#node_a'
            node_b: 'socks5://127.0.0.1:1081#node_b'
        }
        group {
            alpha {
                filter: name(node_a)
                policy: min
            }
            beta {
                filter: name(node_b)
                policy: min
            }
        }
        routing {
            domain(suffix:beta.invalid) -> beta
            fallback: alpha
        }
        "#,
    );
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let shared = plan::share_resident_proxy_groups(plan.proxies);
    let groups = shared.values().cloned().collect::<Vec<_>>();
    assert_eq!(groups.len(), 2);
    for group in &groups {
        assert!(shared.values().any(|shared| Arc::ptr_eq(shared, group)));
    }

    let stop = ResidentStopSignal::shared();
    stop.store(true, Ordering::Relaxed);
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let (_handle, receiver) = resident_health_resuscitation_channel(Arc::clone(&metrics));
    resident_health_scheduler_loop(
        groups,
        shared,
        receiver,
        stop,
        std::env::temp_dir().join("daed-health-scheduler-test-events.jsonl"),
        Arc::new(Mutex::new(())),
        Arc::clone(&metrics),
        Arc::new(dns::ResidentDnsPlan::asis(0)),
        2,
        2,
        ResidentHealthRuntimeConfig::from_parallelism(1, 2, 2, 2),
        None,
        None,
        None,
        None,
    );
    assert_eq!(metrics.snapshot()["healthRoundsStartedTotal"], 0);
    assert_eq!(metrics.snapshot()["healthRoundsActive"], 0);
}

#[tokio::test(flavor = "current_thread")]
async fn shared_health_schedule_runs_one_zero_interval_round_and_updates_selector_state() {
    let closed_port = {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let config = parse_test_config(&format!(
        r#"
        global {{
            lan_interface: daerust0
            check_interval: 0s
            resident_tcp_probe_timeout_ms: 100
            tcp_check_url: 'http://127.0.0.1:{closed_port}/'
            udp_check_dns: '127.0.0.1:{closed_port}'
        }}
        node {{
            node_a: 'socks5://127.0.0.1:{closed_port}#node_a'
        }}
        group {{
            proxy {{
                filter: name(node_a)
                policy: min
            }}
        }}
        routing {{
            fallback: proxy
        }}
        "#
    ));
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let shared = plan::share_resident_proxy_groups(plan.proxies);
    let group = Arc::clone(shared.values().next().unwrap());
    let stop = ResidentStopSignal::shared();
    let (_stop_tx, stop_rx) = watch::channel(false);
    let metrics = Arc::new(ResidentDataplaneMetrics::default());

    run_resident_health_group_schedule(
        Arc::clone(&group),
        stop_rx,
        ResidentHealthScheduleContext {
            stop,
            event_file: std::env::temp_dir().join("daed-health-scheduler-round-test-events.jsonl"),
            event_lock: Arc::new(Mutex::new(())),
            metrics: Arc::clone(&metrics),
            dns: Arc::new(dns::ResidentDnsPlan::asis(0)),
            periodic_candidate_concurrency: 1,
            bootstrap_candidate_concurrency: 1,
            candidate_admission: Arc::new(tokio::sync::Semaphore::new(1)),
            hysteria2_owner_registry: None,
            tuic_owner_registry: None,
            juicity_owner_registry: None,
            anytls_owner_registry: None,
        },
    )
    .await;

    assert!(
        group
            .latency_snapshots()
            .iter()
            .any(|snapshot| snapshot.checked_at_unix > 0)
    );
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["healthRoundsStartedTotal"], 1);
    assert_eq!(snapshot["healthRoundsCompletedTotal"], 1);
    assert_eq!(snapshot["healthRoundsCancelledTotal"], 0);
    assert_eq!(snapshot["healthRoundsActive"], 0);
    let bootstrap = group.health_bootstrap_snapshot_json();
    assert_eq!(bootstrap["state"], json!("completed-no-alive"));
    assert_eq!(bootstrap["observedCandidates"], json!(1));
    assert!(group.select_proxy_for_tcp().is_err());
}

#[test]
fn fixed_group_runs_one_bootstrap_round_without_retaining_health_runtime() {
    let closed_port = {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let config = parse_test_config(&format!(
        r#"
        global {{
            lan_interface: daerust0
            resident_tcp_probe_timeout_ms: 100
            tcp_check_url: 'http://127.0.0.1:{closed_port}/'
            udp_check_dns: '127.0.0.1:{closed_port}'
        }}
        node {{
            node_a: 'socks5://127.0.0.1:{closed_port}#node_a'
        }}
        group {{
            proxy {{
                filter: name(node_a)
                policy: fixed(0)
            }}
        }}
        routing {{
            fallback: proxy
        }}
        "#
    ));
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let shared = plan::share_resident_proxy_groups(plan.proxies);
    let group = Arc::clone(shared.values().next().unwrap());
    assert_eq!(group.select_proxy_for_tcp().unwrap().node_tag, "node_a");
    let stop = ResidentStopSignal::shared();
    let stop_for_failure = Arc::clone(&stop);
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let metrics_for_scheduler = Arc::clone(&metrics);
    let (_handle, receiver) = resident_health_resuscitation_channel(Arc::clone(&metrics));
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let join = std::thread::spawn(move || {
        resident_health_scheduler_loop(
            vec![Arc::clone(&group)],
            shared,
            receiver,
            stop,
            std::env::temp_dir().join("daed-fixed-health-bootstrap-test-events.jsonl"),
            Arc::new(Mutex::new(())),
            metrics_for_scheduler,
            Arc::new(dns::ResidentDnsPlan::asis(0)),
            1,
            1,
            ResidentHealthRuntimeConfig::from_parallelism(1, 1, 1, 1),
            None,
            None,
            None,
            None,
        );
        let _ = done_tx.send(group);
    });

    let group = match done_rx.recv_timeout(Duration::from_secs(2)) {
        Ok(group) => group,
        Err(err) => {
            stop_for_failure.store(true, Ordering::Relaxed);
            let _ = join.join();
            panic!("fixed bootstrap health runtime did not exit: {err}");
        }
    };
    join.join().unwrap();

    assert_eq!(group.select_proxy_for_tcp().unwrap().node_tag, "node_a");
    assert_eq!(
        group.health_bootstrap_snapshot_json()["state"],
        json!("completed-no-alive")
    );
    assert_eq!(metrics.snapshot()["healthRoundsCompletedTotal"], 1);
}

#[tokio::test(flavor = "current_thread")]
async fn udp_resuscitation_runs_on_the_shared_health_runtime() {
    let closed_port = {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let config = parse_test_config(&format!(
        r#"
        global {{
            lan_interface: daerust0
            resident_tcp_probe_timeout_ms: 100
            tcp_check_url: 'http://127.0.0.1:{closed_port}/'
            udp_check_dns: '127.0.0.1:{closed_port}'
        }}
        node {{
            node_a: 'socks5://127.0.0.1:{closed_port}#node_a'
        }}
        group {{
            proxy {{
                filter: name(node_a)
                policy: min
            }}
        }}
        routing {{
            fallback: proxy
        }}
        "#
    ));
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let shared = plan::share_resident_proxy_groups(plan.proxies);
    let outbound = *shared.keys().next().unwrap();
    let stop = ResidentStopSignal::shared();
    let (stop_tx, stop_rx) = watch::channel(false);
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let (handle, receiver) = resident_health_resuscitation_channel(Arc::clone(&metrics));
    let dispatcher = tokio::spawn(run_resident_health_resuscitation_dispatcher(
        shared,
        receiver,
        Arc::clone(&stop),
        stop_rx,
        Arc::clone(&metrics),
        Arc::new(dns::ResidentDnsPlan::asis(0)),
        1,
        Arc::new(tokio::sync::Semaphore::new(1)),
        None,
        None,
        None,
        None,
    ));

    handle.trigger(outbound, NetworkType::DATA_UDP4);
    tokio::time::timeout(Duration::from_secs(2), async {
        while metrics.snapshot()["healthRoundsCompletedTotal"] != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    stop.store(true, Ordering::Relaxed);
    let _ = stop_tx.send(true);
    dispatcher.await.unwrap();

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["healthResuscitationQueued"], 1);
    assert_eq!(snapshot["healthResuscitationQueueFull"], 0);
    assert_eq!(snapshot["healthRoundsStartedTotal"], 1);
    assert_eq!(snapshot["healthRoundsCompletedTotal"], 1);
    assert_eq!(snapshot["healthRoundsActive"], 0);
}

#[test]
fn production_health_path_has_no_per_group_thread_or_transient_round_runtime() {
    let workers = include_str!("../../../src/workers.rs");
    let generation_builder = include_str!("../../../src/generation_builder.rs");
    let checks = include_str!("../../../src/health_checks.rs");
    assert!(!workers.contains("health-check-loop"));
    assert!(!workers.contains("for health_group in"));
    assert!(generation_builder.contains("health-check-scheduler"));
    assert!(!checks.contains("build_transient_probe_runtime(\"resident group health probe\")"));
}

fn parse_test_config(input: &str) -> Config {
    let sections = ::config::parser::parse_config(input).unwrap();
    ::config::schema::build_config(&sections).unwrap()
}

#[test]
fn health_scheduler_explicit_refresh_reports_full_and_closed() {
    let (handle, mut receiver) = resident_health_resuscitation_channel_with_depth(
        1,
        Arc::new(ResidentDataplaneMetrics::default()),
    );
    handle.refresh(1).unwrap();
    assert_eq!(handle.refresh(2), Err("health_queue_full"));
    receiver.try_recv().unwrap();
    drop(receiver);
    assert_eq!(handle.refresh(1), Err("health_unavailable"));
}

#[test]
fn periodic_sweep_spreads_candidate_starts_across_one_interval() {
    assert_eq!(
        periodic_spacing(Duration::from_secs(30), 100),
        Duration::from_millis(300)
    );
    assert_eq!(
        periodic_spacing(Duration::from_secs(30), 1),
        Duration::from_secs(30)
    );
    assert!(periodic_spacing(Duration::ZERO, 0).is_zero());
}

#[tokio::test]
async fn a_pending_v6_response_does_not_block_the_first_ipv4_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn line(s: &mut tokio::net::TcpStream) -> String {
        let mut req = Vec::new();
        while !req.ends_with(b"\r\n\r\n") && req.len() < 2048 {
            req.push(s.read_u8().await.unwrap());
        }
        String::from_utf8(req)
            .unwrap()
            .lines()
            .next()
            .unwrap()
            .to_owned()
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = parse_test_config(&format!(
        r#"
        global {{
            lan_interface: daerust0
            check_interval: 0s
            tcp_check_http_method: POST
            tcp_check_url: 'http://localhost/generate_204?t=2,127.0.0.1,::1'
            resident_tcp_probe_timeout_ms: 3000
            udp_check_dns: '127.0.0.1:9'
        }}
        node {{
            node_a: 'http://{address}#node_a'
        }}
        group {{
            proxy {{
                filter: name(node_a)
                policy: min_moving_avg
            }}
        }}
        routing {{ fallback: proxy }}
    "#
    ));
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = Arc::new(plan.default_proxy_group().unwrap().clone());
    let stop = ResidentStopSignal::shared();
    group.begin_health_bootstrap();
    let waiter = group
        .health_bootstrap
        .initial_wait(NetworkType::TCP4, true)
        .unwrap();
    let round = tokio::spawn(run_resident_group_health_check_round_async(
        group.clone(),
        stop.clone(),
        1,
        Duration::ZERO,
        Arc::new(tokio::sync::Semaphore::new(1)),
        Arc::new(dns::ResidentDnsPlan::asis(0)),
        ResidentTransportOwnerRegistries::default(),
    ));
    let mut pending = None;
    tokio::time::timeout(Duration::from_secs(2), async {
        for _ in 0..2 {
            let (mut s, _) = listener.accept().await.unwrap();
            let dest = line(&mut s).await;
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            assert_eq!(line(&mut s).await, "HEAD /generate_204?t=2 HTTP/1.1");
            if dest.contains("127.0.0.1") {
                s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            } else {
                pending = Some(s);
            }
        }
    })
    .await
    .unwrap();
    let mut stalled = pending.unwrap();
    tokio::time::timeout(Duration::from_millis(800), waiter)
        .await
        .unwrap();
    assert_eq!(
        group
            .select_proxy_for_tcp_runtime(NetworkType::TCP4, true)
            .unwrap()
            .node_tag,
        "node_a"
    );
    assert!(
        group
            .select_proxy_for_tcp_runtime(NetworkType::TCP6, true)
            .is_err()
    );
    assert!(!round.is_finished());
    stalled
        .write_all(b"HTTP/1.1 302 Found\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(4), round)
        .await
        .unwrap()
        .unwrap();
    assert!(
        group
            .select_proxy_for_tcp_runtime(NetworkType::TCP6, true)
            .is_err()
    );
}
