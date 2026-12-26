use super::*;

#[test]
fn packed_work_gauges_survive_concurrent_forward_reverse_and_cross_word_moves() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            let metrics = Arc::clone(&metrics);
            scope.spawn(move || {
                for _ in 0..10000 {
                    let mut guard = ResidentUdpWorkGuard::new(
                        Arc::clone(&metrics),
                        ResidentUdpWorkStage::Session,
                    );
                    for stage in [
                        ResidentUdpWorkStage::Dispatch,
                        ResidentUdpWorkStage::Session,
                        ResidentUdpWorkStage::Processing,
                        ResidentUdpWorkStage::Reply,
                        ResidentUdpWorkStage::Processing,
                        ResidentUdpWorkStage::Dispatch,
                    ] {
                        guard.transition(stage);
                    }
                }
            });
        }
    });
    assert_eq!(
        metrics.udp_dispatch_session_current.load(Ordering::Relaxed),
        0
    );
    assert_eq!(
        metrics.udp_reply_processing_current.load(Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn udp_work_gauges_follow_failed_enqueue_and_cancelled_processing() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
    sender
        .try_send(ResidentUdpWorkGuard::new(
            Arc::clone(&metrics),
            ResidentUdpWorkStage::Dispatch,
        ))
        .unwrap_or_else(|_| panic!("first enqueue"));
    let failed = sender.try_send(ResidentUdpWorkGuard::new(
        Arc::clone(&metrics),
        ResidentUdpWorkStage::Dispatch,
    ));
    assert!(failed.is_err());
    drop(failed);
    assert_eq!(metrics.traffic_counters().queue_depth, 1);
    let mut work = receiver.recv().await.unwrap();
    work.transition(ResidentUdpWorkStage::Session);
    assert_eq!(metrics.traffic_counters().queue_depth, 1);
    work.transition(ResidentUdpWorkStage::Processing);
    assert_eq!(metrics.traffic_counters().queue_depth, 0);
    assert_eq!(metrics.traffic_counters().udp_inflight_work, 1);
    let task = tokio::spawn(async move {
        let _work = work;
        std::future::pending::<()>().await;
    });
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(metrics.traffic_counters().udp_inflight_work, 0);
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    sender
        .try_send(ResidentUdpWorkGuard::new(
            Arc::clone(&metrics),
            ResidentUdpWorkStage::Reply,
        ))
        .unwrap_or_else(|_| panic!("reply enqueue"));
    drop(receiver);
    assert_eq!(metrics.traffic_counters().queue_depth, 0);
}

#[test]
fn udp_work_releases_during_unwind_and_downstream_counts_empty_packets() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let result = std::panic::catch_unwind({
        let metrics = Arc::clone(&metrics);
        move || {
            let _work = ResidentUdpWorkGuard::new(metrics, ResidentUdpWorkStage::Processing);
            panic!("injected processing panic");
        }
    });
    assert!(result.is_err());
    assert_eq!(metrics.traffic_counters().udp_inflight_work, 0);
    metrics.udp_response_received();
    assert_eq!(metrics.traffic_counters().packet_total, 1);
    assert_eq!(metrics.traffic_counters().download_total, 0);
}

#[test]
fn typed_traffic_counters_match_detailed_metrics_json() {
    let metrics = ResidentDataplaneMetrics::default();
    metrics.add_upload(101);
    metrics.add_download(202);
    metrics.udp_ingress_packets.store(303, Ordering::Relaxed);
    metrics
        .tcp_admission_accepted_total
        .store(10, Ordering::Relaxed);
    metrics.dns_fast_path_completed.store(20, Ordering::Relaxed);
    metrics.dns_udp_pending_current.store(2, Ordering::Relaxed);
    metrics
        .proxy_dns_udp_queued_current
        .store(3, Ordering::Relaxed);
    metrics
        .proxy_dns_udp_pending_current
        .store(4, Ordering::Relaxed);
    metrics.tcp_admission_active.store(5, Ordering::Relaxed);
    metrics.dns_fast_path_active.store(6, Ordering::Relaxed);
    metrics.health_rounds_active.store(7, Ordering::Relaxed);
    metrics.active_tcp_connections.store(3, Ordering::Relaxed);
    metrics.active_udp_sessions.store(4, Ordering::Relaxed);

    let traffic = metrics.traffic_counters();
    let detailed = metrics.snapshot();

    assert_eq!(
        traffic,
        ResidentTrafficCounters {
            upload_total: 101,
            download_total: 202,
            packet_total: 303,
            request_total: 30,
            queue_depth: 9,
            inflight_work: 18,
            udp_inflight_work: 0,
            active_tcp_connections: 3,
            active_udp_sessions: 4,
        }
    );
    assert_eq!(detailed["uploadTotal"], traffic.upload_total);
    assert_eq!(detailed["downloadTotal"], traffic.download_total);
    assert_eq!(
        detailed["activeTcpConnections"],
        traffic.active_tcp_connections
    );
    assert_eq!(detailed["activeUdpSessions"], traffic.active_udp_sessions);
}

#[test]
fn striped_traffic_totals_survive_thread_exit_and_collisions() {
    let m = ResidentDataplaneMetrics::default();
    std::thread::scope(|scope| {
        for _ in 0..17 {
            scope.spawn(|| {
                for _ in 0..500 {
                    m.add_upload(31);
                    m.add_download(11);
                    m.udp_session_dispatch_queued();
                    m.udp_session_reused();
                    m.udp_response_received();
                    m.udp_response_validated();
                    m.udp_reply_sent_count(2);
                }
            });
        }
    });
    let t = m.traffic_counters();
    assert_eq!(
        (t.upload_total, t.download_total, t.packet_total),
        (263500, 93500, 8500)
    );
    let snapshot = m.snapshot();
    for key in [
        "udpSessionDispatchQueued",
        "udpSessionReused",
        "udpResponsePackets",
        "udpResponseValidated",
    ] {
        assert_eq!(snapshot[key], 8500, "{key}");
    }
    assert_eq!(snapshot["udpReplySent"], 17000);
    assert_eq!(m.traffic_counters(), t);
}
