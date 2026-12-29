use super::*;

#[tokio::test(flavor = "current_thread")]
async fn continuous_health_refill_does_not_wait_for_the_slowest_active_candidate() {
    let active = Arc::new(AtomicUsize::new(0));
    let maximum_active = Arc::new(AtomicUsize::new(0));
    let completion_order = Arc::new(Mutex::new(Vec::new()));

    let status = run_bounded_health_futures_continuously(0..3, 2, |candidate| {
        let active = Arc::clone(&active);
        let maximum_active = Arc::clone(&maximum_active);
        let completion_order = Arc::clone(&completion_order);
        async move {
            let current = active.fetch_add(1, Ordering::Relaxed).saturating_add(1);
            maximum_active.fetch_max(current, Ordering::Relaxed);
            let delay = if candidate == 0 {
                Duration::from_millis(40)
            } else {
                Duration::from_millis(5)
            };
            tokio::time::sleep(delay).await;
            completion_order
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(candidate);
            active.fetch_sub(1, Ordering::Relaxed);
            HealthCheckRoundStatus::Completed
        }
    })
    .await;

    assert_eq!(status, HealthCheckRoundStatus::Completed);
    assert_eq!(maximum_active.load(Ordering::Relaxed), 2);
    assert_eq!(
        *completion_order
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
        vec![1, 2, 0]
    );
}

#[tokio::test(flavor = "current_thread")]
async fn global_health_candidate_admission_bounds_waiting_probe_execution() {
    let admission = Arc::new(tokio::sync::Semaphore::new(2));
    let stop = ResidentStopSignal::shared();
    let active = Arc::new(AtomicUsize::new(0));
    let maximum_active = Arc::new(AtomicUsize::new(0));
    let mut tasks = tokio::task::JoinSet::new();

    for _ in 0..12 {
        let admission = Arc::clone(&admission);
        let stop = Arc::clone(&stop);
        let active = Arc::clone(&active);
        let maximum_active = Arc::clone(&maximum_active);
        tasks.spawn(async move {
            let permit = acquire_health_candidate_permit_until_stopped(stop, admission)
                .await
                .unwrap();
            let current = active.fetch_add(1, Ordering::Relaxed).saturating_add(1);
            maximum_active.fetch_max(current, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(2)).await;
            active.fetch_sub(1, Ordering::Relaxed);
            drop(permit);
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }

    assert_eq!(maximum_active.load(Ordering::Relaxed), 2);
    assert_eq!(admission.available_permits(), 2);
}

#[test]
fn hostname_check_target_does_not_invent_ipv4_family() {
    let target = plan::ResidentTcpCheckTarget {
        target: "health.example:80".to_owned(),
        network_type: None,
    };
    assert_eq!(target.network_type_hint(), None);
}

#[test]
fn health_result_without_attempted_family_is_not_recorded() {
    let config = group_fixture::proxy_group("min", "127.0.0.1", None);
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();

    assert!(!record_resident_candidate_health_result(
        group, "node_a", None, None, 10,
    ));
    let snapshot = group.latency_snapshots().pop().unwrap();
    assert_eq!(snapshot.checked_at_unix, 0);
    assert!(!snapshot.alive);
}

#[test]
fn resident_health_check_round_cancelled_before_probe_does_not_seed_latency_state() {
    let config = group_fixture::loopback_pair("min");
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = Arc::new(plan.default_proxy_group().unwrap().clone());
    let candidates = group.probe_candidates();
    assert!(!candidates.is_empty());

    let stop = ResidentStopSignal::shared();
    stop.store(true, Ordering::Relaxed);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let status = runtime.block_on(run_resident_group_health_checks_concurrent_async(
        Arc::clone(&group),
        &candidates,
        2,
        Duration::ZERO,
        stop,
        Arc::new(tokio::sync::Semaphore::new(2)),
        Arc::new(dns::ResidentDnsPlan::asis(0)),
        ResidentTransportOwnerRegistries::default(),
    ));

    assert_eq!(status, HealthCheckRoundStatus::Cancelled);
    assert!(
        group
            .latency_snapshots()
            .iter()
            .all(|snapshot| !snapshot.alive
                && snapshot.latency_ms.is_none()
                && snapshot.checked_at_unix == 0)
    );
}

#[test]
fn absent_health_families_become_unavailable_without_fake_timeout_latency() {
    let config = group_fixture::proxy_group("min", "192.0.2.1", None);
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    let mut candidates = group.probe_candidates().to_vec();
    let absent = plan::ResidentHealthTargetFamilies {
        ipv4: plan::ResidentHealthTargetFamily::Absent,
        ipv6: plan::ResidentHealthTargetFamily::Absent,
    };
    let tcp_resolver = candidates[0]
        .tcp_check
        .resolver
        .clone()
        .with_test_result(absent.clone());
    let udp_resolver = candidates[0]
        .udp_check
        .resolver
        .clone()
        .with_test_result(absent);
    let profile = candidates[0].profile_mut_for_test();
    profile.tcp_check.resolver = tcp_resolver;
    profile.udp_check.resolver = udp_resolver;

    run_resident_group_health_checks(group, &candidates);

    let snapshots = group.health_state_snapshots();
    for network_type in [
        NetworkType::TCP4,
        NetworkType::TCP6,
        NetworkType::DNS_UDP4,
        NetworkType::DNS_UDP6,
    ] {
        let snapshot = snapshots
            .iter()
            .find(|snapshot| snapshot.network_type == network_type)
            .unwrap();
        assert_eq!(snapshot.health_state, ::protocols::HealthState::Unavailable);
        assert_eq!(snapshot.latency_ms, None);
        assert_ne!(snapshot.latency_ms, Some(::protocols::dialer::TIMEOUT_MS));
    }
}

#[test]
fn transient_resolver_unknown_preserves_a_known_alive_family() {
    let config = group_fixture::proxy_group("min", "192.0.2.1", None);
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    group
        .record_health_state(
            "node_a",
            NetworkType::TCP4,
            ::protocols::HealthState::Alive,
            Some(19),
            10,
        )
        .unwrap();
    let mut candidates = group.probe_candidates().to_vec();
    let unknown = plan::ResidentHealthTargetFamilies {
        ipv4: plan::ResidentHealthTargetFamily::Unknown("temporary resolver failure".to_owned()),
        ipv6: plan::ResidentHealthTargetFamily::Unknown("temporary resolver failure".to_owned()),
    };
    let tcp_resolver = candidates[0]
        .tcp_check
        .resolver
        .clone()
        .with_test_result(unknown);
    let udp_resolver = candidates[0].udp_check.resolver.clone().with_test_result(
        plan::ResidentHealthTargetFamilies {
            ipv4: plan::ResidentHealthTargetFamily::Absent,
            ipv6: plan::ResidentHealthTargetFamily::Absent,
        },
    );
    let profile = candidates[0].profile_mut_for_test();
    profile.tcp_check.resolver = tcp_resolver;
    profile.udp_check.resolver = udp_resolver;

    run_resident_group_health_checks(group, &candidates);

    let snapshot = group
        .health_state_snapshots()
        .into_iter()
        .find(|snapshot| snapshot.network_type == NetworkType::TCP4)
        .unwrap();
    assert_eq!(snapshot.health_state, ::protocols::HealthState::Alive);
    assert_eq!(snapshot.latency_ms, Some(19));
    assert_eq!(snapshot.last_success_at_unix, 10);
    assert!(snapshot.last_unknown_at_unix >= 10);
}

#[test]
fn preferred_latency_snapshots_prefers_newer_failed_error_over_old_placeholder_latency() {
    let values = preferred_latency_snapshots([
        json!({
            "linkHash": "sha256:one",
            "latencyMs": 10000,
            "alive": false,
            "checkedAtUnix": 10,
            "message": "unavailable",
        }),
        json!({
            "linkHash": "sha256:one",
            "latencyMs": null,
            "alive": false,
            "checkedAtUnix": 11,
            "message": "TLS handshake failed unexpected EOF",
        }),
    ]);
    assert_eq!(values.len(), 1);
    assert_eq!(
        values[0]["message"],
        json!("TLS handshake failed unexpected EOF")
    );
    assert_eq!(values[0]["latencyMs"], Value::Null);
}

#[test]
fn preferred_latency_snapshots_keeps_alive_result_over_newer_failure() {
    let values = preferred_latency_snapshots([
        json!({
            "linkHash": "sha256:one",
            "latencyMs": 120,
            "alive": true,
            "checkedAtUnix": 10,
            "message": null,
        }),
        json!({
            "linkHash": "sha256:one",
            "latencyMs": null,
            "alive": false,
            "checkedAtUnix": 11,
            "message": "timeout",
        }),
    ]);
    assert_eq!(values.len(), 1);
    assert_eq!(values[0]["latencyMs"], json!(120));
    assert_eq!(values[0]["alive"], json!(true));
}

#[test]
fn preferred_tcp_probe_result_uses_best_successful_target() {
    let result = preferred_tcp_probe_result(&[
        ResidentTcpTargetProbeResult {
            index: 0,
            target: "192.0.2.1:80".to_owned(),
            network_type: Some(NetworkType::TCP4),
            latency_ms: Some(90),
            message: None,
        },
        ResidentTcpTargetProbeResult {
            index: 1,
            target: "[2001:db8::1]:80".to_owned(),
            network_type: Some(NetworkType::TCP6),
            latency_ms: Some(30),
            message: None,
        },
    ])
    .unwrap();

    assert_eq!(result.network_type, Some(NetworkType::TCP6));
    assert_eq!(result.latency_ms, Some(30));
    assert_eq!(result.message, None);
}

#[test]
fn preferred_tcp_probe_result_keeps_success_over_earlier_failure() {
    let result = preferred_tcp_probe_result(&[
        ResidentTcpTargetProbeResult {
            index: 0,
            target: "192.0.2.1:80".to_owned(),
            network_type: Some(NetworkType::TCP4),
            latency_ms: None,
            message: Some("timeout".to_owned()),
        },
        ResidentTcpTargetProbeResult {
            index: 1,
            target: "[2001:db8::1]:80".to_owned(),
            network_type: Some(NetworkType::TCP6),
            latency_ms: Some(42),
            message: None,
        },
    ])
    .unwrap();

    assert_eq!(result.network_type, Some(NetworkType::TCP6));
    assert_eq!(result.latency_ms, Some(42));
    assert_eq!(result.message, None);
}

#[test]
fn preferred_tcp_probe_result_reports_all_target_failures() {
    let result = preferred_tcp_probe_result(&[
        ResidentTcpTargetProbeResult {
            index: 0,
            target: "192.0.2.1:80".to_owned(),
            network_type: Some(NetworkType::TCP4),
            latency_ms: None,
            message: Some("connect failed".to_owned()),
        },
        ResidentTcpTargetProbeResult {
            index: 1,
            target: "[2001:db8::1]:80".to_owned(),
            network_type: Some(NetworkType::TCP6),
            latency_ms: None,
            message: Some("timeout".to_owned()),
        },
    ])
    .unwrap();

    assert_eq!(result.network_type, Some(NetworkType::TCP4));
    assert_eq!(result.latency_ms, None);
    assert_eq!(
        result.message.as_deref(),
        Some(
            "all TCP check targets failed: 192.0.2.1:80: connect failed; [2001:db8::1]:80: timeout"
        )
    );
}

#[test]
fn failed_hostname_probe_preserves_unknown_family() {
    let result = preferred_tcp_probe_result(&[ResidentTcpTargetProbeResult {
        index: 0,
        target: "health.example:80".to_owned(),
        network_type: None,
        latency_ms: None,
        message: Some("resolve failed".to_owned()),
    }])
    .unwrap();

    assert_eq!(result.network_type, None);
    assert_eq!(result.latency_ms, None);
    assert_eq!(
        result.message.as_deref(),
        Some("health.example:80: resolve failed")
    );
}

#[tokio::test]
async fn paced_admission_spreads_starts_and_can_be_cancelled() {
    let stop = crate::ResidentStopSignal::shared();
    let pacer = HealthPacer::new(Duration::from_millis(25));
    let start = tokio::time::Instant::now();
    let (a, b, c) = tokio::join!(pacer.admit(&stop), pacer.admit(&stop), pacer.admit(&stop));
    assert!(a && b && c);
    assert!(start.elapsed() >= Duration::from_millis(50));
    let slow = HealthPacer::new(Duration::from_secs(30));
    assert!(slow.admit(&stop).await);
    stop.store(true, Ordering::Release);
    assert!(
        !tokio::time::timeout(Duration::from_millis(150), slow.admit(&stop))
            .await
            .unwrap()
    );
}
