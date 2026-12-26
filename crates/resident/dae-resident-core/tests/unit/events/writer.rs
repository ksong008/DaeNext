use super::*;
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

#[test]
fn resident_event_writer_drops_datapath_errors_when_queue_is_full() {
    let (sender, receiver) = commands::channel(1);
    sender
        .try_send(ResidentEventWriterCommand::Prune(mpsc::sync_channel(1).0))
        .unwrap();
    let metrics = Arc::new(ResidentEventWriterMetrics::new(1));
    let handle = ResidentEventWriterHandle {
        inner: Arc::new(ResidentEventWriterInner {
            stopping: AtomicBool::new(false),
            path: std::env::temp_dir().join(format!(
                "resident-event-writer-drop-test-{}",
                std::process::id()
            )),
            lock: Arc::new(Mutex::new(())),
            sender,
            metrics: Arc::clone(&metrics),
        }),
    };

    handle.submit(ResidentEvent::new(json!({
        "event": "udp_exchange_failed",
        "error": "sample",
    })));

    drop(receiver);
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["droppedCount"], json!(1));
    assert_eq!(snapshot["droppedByClass"]["error"], json!(1));
    assert_eq!(snapshot["lastWriteError"], Value::Null);
}

#[test]
fn resident_event_full_queue_critical_policy_is_lifecycle_only() {
    assert!(ResidentEvent::new(json!({"event": "tcp_worker_started"})).is_critical());
    assert!(ResidentEvent::new(json!({"event": "runtime_reload_finished"})).is_critical());
    assert!(ResidentEvent::new(json!({"event": "resident_fatal_error"})).is_critical());
    assert!(!ResidentEvent::new(json!({"event": "tcp_connection_failed"})).is_critical());
    assert!(!ResidentEvent::new(json!({"event": "udp_exchange_failed"})).is_critical());
}

#[test]
fn resident_event_writer_control_send_obeys_timeout_when_queue_is_full() {
    let (sender, _receiver) = commands::channel(1);
    sender
        .try_send(ResidentEventWriterCommand::Prune(mpsc::sync_channel(1).0))
        .unwrap();
    let handle = ResidentEventWriterHandle {
        inner: Arc::new(ResidentEventWriterInner {
            stopping: AtomicBool::new(false),
            path: std::env::temp_dir().join(format!(
                "resident-event-writer-control-timeout-test-{}",
                std::process::id()
            )),
            lock: Arc::new(Mutex::new(())),
            sender,
            metrics: Arc::new(ResidentEventWriterMetrics::new(1)),
        }),
    };

    let started = Instant::now();
    let timeout = Duration::from_millis(25);
    let result = handle.control_with_timeout(ResidentEventWriterCommand::Prune, timeout);

    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert!(started.elapsed() < timeout * 4);
}

#[test]
fn resident_event_writer_control_ack_obeys_the_same_deadline() {
    let (sender, mut receiver) = commands::channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let worker = thread::spawn(move || {
        let command = receiver.blocking_recv().unwrap();
        release_rx.recv().unwrap();
        drop(command);
    });
    let handle = ResidentEventWriterHandle {
        inner: Arc::new(ResidentEventWriterInner {
            stopping: AtomicBool::new(false),
            path: std::env::temp_dir().join(format!(
                "resident-event-writer-ack-timeout-test-{}",
                std::process::id()
            )),
            lock: Arc::new(Mutex::new(())),
            sender,
            metrics: Arc::new(ResidentEventWriterMetrics::new(1)),
        }),
    };

    let timeout = Duration::from_millis(25);
    let started = Instant::now();
    let result = handle.control_with_timeout(ResidentEventWriterCommand::Prune, timeout);
    release_tx.send(()).unwrap();
    worker.join().unwrap();

    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    assert!(started.elapsed() < timeout * 4);
}

#[test]
fn resident_event_writer_shutdown_does_not_join_a_blocked_writer_past_deadline() {
    let path = std::env::temp_dir().join(format!(
        "resident-event-writer-shutdown-deadline-test-{}",
        std::process::id()
    ));
    let (sender, _receiver) = commands::channel(1);
    let metrics = Arc::new(ResidentEventWriterMetrics::new(1));
    let handle = ResidentEventWriterHandle {
        inner: Arc::new(ResidentEventWriterInner {
            stopping: AtomicBool::new(false),
            path,
            lock: Arc::new(Mutex::new(())),
            sender,
            metrics,
        }),
    };
    let (completion_tx, completion_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let thread = thread::spawn(move || {
        release_rx.recv().unwrap();
        let _ = completion_tx.send(ResidentEventWriterExit::Completed);
    });
    let mut runtime = ResidentEventWriterRuntime {
        handle,
        thread: Some(thread),
        completion: Some(completion_rx),
    };

    let timeout = Duration::from_millis(25);
    let started = Instant::now();
    let shutdown = runtime.shutdown_until(deadline_after(timeout));

    assert_eq!(shutdown["status"], "fail");
    assert_eq!(shutdown["threadJoined"], false);
    assert_eq!(shutdown["threadTimedOut"], true);
    assert!(started.elapsed() < timeout * 4);

    release_tx.send(()).unwrap();
    assert_eq!(
        runtime.wait_for_completion_until(deadline_after(Duration::from_secs(1))),
        Some(ResidentEventWriterExit::Completed)
    );
}

#[test]
fn resident_event_writer_critical_drop_does_not_block_when_queue_is_full() {
    let (sender, _receiver) = commands::channel(1);
    sender
        .try_send(ResidentEventWriterCommand::Prune(mpsc::sync_channel(1).0))
        .unwrap();
    let metrics = Arc::new(ResidentEventWriterMetrics::new(1));
    let handle = ResidentEventWriterHandle {
        inner: Arc::new(ResidentEventWriterInner {
            stopping: AtomicBool::new(false),
            path: std::env::temp_dir().join(format!(
                "resident-event-writer-critical-drop-test-{}",
                std::process::id()
            )),
            lock: Arc::new(Mutex::new(())),
            sender,
            metrics: Arc::clone(&metrics),
        }),
    };

    // A Startup-class (critical) event with a full queue used to block the
    // caller for up to the 5s control timeout; the async hot path must never
    // block on event submission.
    let started = Instant::now();
    handle.submit(ResidentEvent::new(json!({"event": "tcp_worker_started"})));
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "critical event submit blocked for {elapsed:?}; async hot path must be non-blocking"
    );
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["droppedCount"], json!(1));
    assert_eq!(snapshot["droppedByClass"]["startup"], json!(1));
    assert!(
        snapshot["lastWriteError"].is_string(),
        "dropping a critical event must be surfaced in the writer error metrics"
    );
}

#[test]
fn resident_event_writer_panic_clears_active_writer_and_events_are_delivered_directly() {
    let _guard = super::super::tests::event_test_guard();
    let dir = std::env::temp_dir().join(format!(
        "resident-event-writer-panic-test-{}-{}",
        std::process::id(),
        super::super::current_unix()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("events.jsonl");
    let fallback_lock = Arc::new(Mutex::new(()));
    let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
    let sink_panics = Arc::new(AtomicBool::new(true));
    let sink_panics_captured = Arc::clone(&sink_panics);
    let captured_sink = Arc::clone(&captured);
    super::super::set_event_log_sink(Some(Arc::new(move |event| {
        if sink_panics_captured.swap(false, Ordering::Relaxed) {
            panic!("injected sink panic");
        }
        captured_sink.lock().unwrap().push(event.clone());
    })));
    super::super::set_event_log_policies(None, None);
    let mut writer = ResidentEventWriterRuntime::start(path.clone(), Arc::clone(&fallback_lock), 2);

    // Event 1 is processed by the writer thread, whose sink dispatch panics.
    super::super::append_event(
        &path,
        &fallback_lock,
        json!({"event": "tcp_worker_started"}),
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if writer
            .thread
            .as_ref()
            .is_some_and(|thread| thread.is_finished())
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "writer thread did not exit after injected sink panic"
        );
        thread::sleep(Duration::from_millis(10));
    }

    // The panicked writer must no longer be the active writer, otherwise
    // submissions would hit the disconnected channel and be lost forever.
    let slot = ACTIVE_EVENT_WRITER.get();
    assert!(
        slot.is_none_or(|slot| slot.load().is_none()),
        "panicked writer must be cleared from ACTIVE_EVENT_WRITER"
    );

    // Event 2 falls back to direct sink dispatch and must still be delivered.
    super::super::append_event(
        &path,
        &fallback_lock,
        json!({"event": "tcp_worker_started"}),
    );

    let events = captured.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event"], json!("tcp_worker_started"));
    drop(events);

    writer.shutdown();
    super::super::set_event_log_sink(None);
    std::fs::remove_dir_all(dir).unwrap();
}

impl ResidentEventWriterRuntime {
    pub fn shutdown(&mut self) -> Value {
        self.shutdown_until(deadline_after(RESIDENT_EVENT_WRITER_CONTROL_TIMEOUT))
    }
}

impl ResidentEventWriterHandle {
    pub(in super::super) fn submit(&self, event: ResidentEvent) {
        submit_event(&self.inner, event).unwrap();
    }
}

#[test]
fn event_bytes_released_on_queue_rejection_and_disconnect() {
    let (sender, receiver) = commands::channel(1);
    let metrics = Arc::new(ResidentEventWriterMetrics::new(1));
    let inner = ResidentEventWriterInner {
        stopping: AtomicBool::new(false),
        path: PathBuf::new(),
        lock: Arc::new(Mutex::new(())),
        sender,
        metrics: Arc::clone(&metrics),
    };
    let small = || ResidentEvent::new(json!({"event":"udp_packet_finished"}));
    submit_event(&inner, small()).unwrap();
    let charged = metrics.snapshot()["queueBytes"].as_u64().unwrap();
    assert!(charged > 0);
    submit_event(&inner, small()).unwrap();
    assert_eq!(metrics.snapshot()["queueBytes"], charged);
    drop(receiver);
    assert_eq!(metrics.snapshot()["queueBytes"], 0);
    submit_event(&inner, small()).unwrap();
    assert_eq!(metrics.snapshot()["queueBytes"], 0);
    for name in ["udp_session_started", "udp_packet_finished"] {
        submit_event(
            &inner,
            ResidentEvent::new(json!({"event":name,"data":"x".repeat(65536)})),
        )
        .unwrap();
    }
    let report = metrics.snapshot();
    assert_eq!(report["byteBudgetDrops"], 2);
    assert_eq!(report["queueBytes"], 0);
    assert_eq!(report["droppedCount"], 4);
}

fn fixture(
    capacity: usize,
) -> (
    Arc<ResidentEventWriterInner>,
    commands::Receiver<ResidentEventWriterCommand>,
) {
    let (sender, rx) = commands::channel(capacity);
    (
        Arc::new(ResidentEventWriterInner {
            stopping: AtomicBool::new(false),
            path: PathBuf::new(),
            lock: Arc::new(Mutex::new(())),
            sender,
            metrics: Arc::new(ResidentEventWriterMetrics::new(capacity as u64)),
        }),
        rx,
    )
}

#[test]
fn critical_reserve_survives_packet_pressure_and_drains_in_order() {
    let _guard = super::super::tests::event_test_guard();
    let (tx, rx) = mpsc::channel();
    super::super::set_checked_event_log_sink(move |v, critical| {
        tx.send((v["id"].as_u64().unwrap(), critical)).unwrap();
        Ok(())
    });
    for name in [
        "runtime_reload_finished",
        "tcp_worker_started",
        "resident_fatal_error",
    ] {
        for byte_pressure in [false, true] {
            let (inner, mut receiver) = fixture(4);
            let n = if byte_pressure { 1 } else { 3 };
            for id in 0..=n {
                let event = if id % 2 == 0 {
                    "udp_session_started"
                } else {
                    "udp_packet_finished"
                };
                let payload = "a".repeat(if byte_pressure { 31000 } else { 0 });
                submit_event(
                    &inner,
                    ResidentEvent::new(json!({"event":event,"id":id,"payload":payload})),
                )
                .unwrap();
            }
            submit_event(&inner, ResidentEvent::new(json!({"event":name,"id":10}))).unwrap();
            let before = inner.metrics.snapshot();
            assert_eq!(before["droppedCount"], 1);
            assert_eq!(before["byteBudgetDrops"], u64::from(byte_pressure));
            assert_eq!(before["queueDepth"], n + 1);
            receiver.close();
            assert_eq!(
                run_event_writer(&inner, &mut receiver),
                ResidentEventWriterExit::Completed
            );
            assert_eq!(
                rx.try_iter().collect::<Vec<_>>(),
                (0..n)
                    .map(|id| (id, false))
                    .chain([(10, true)])
                    .collect::<Vec<_>>()
            );
            let end = inner.metrics.snapshot();
            assert_eq!(end["queueDepth"], 0);
            assert_eq!(end["queueBytes"], 0);
            assert_eq!(end["criticalDeliveryFailures"], 0);
        }
    }
    super::super::set_event_log_sink(None);
}

#[test]
fn stop_drains_racing_sends_and_returns_late_critical_record() {
    let _guard = super::super::tests::event_test_guard();
    let (inner, mut receiver) = fixture(4);
    inner.request_stop();
    let event = || ResidentEvent::new(json!({"event":"runtime_reload_finished"}));
    submit_event(&inner, event()).unwrap();
    let (seen, values) = mpsc::channel();
    super::super::set_checked_event_log_sink(move |_, critical| {
        seen.send(critical).unwrap();
        Ok(())
    });
    run_event_writer(&inner, &mut receiver);
    assert_eq!(values.try_iter().collect::<Vec<_>>(), [true]);
    assert!(submit_event(&inner, event()).unwrap_err().is_critical());
    let report = inner.metrics.snapshot();
    assert_eq!(report["queueDepth"], 0);
    assert_eq!(report["queueBytes"], 0);
    assert_eq!(report["droppedCount"], 0);
    super::super::set_event_log_sink(None);
}

#[test]
fn critical_sink_rejection_is_visible_at_shutdown_without_replaying() {
    let _guard = super::super::tests::event_test_guard();
    let (tx, rx) = mpsc::channel();
    super::super::set_checked_event_log_sink(move |_, critical| {
        tx.send(critical).unwrap();
        Err(std::io::Error::other("injected product rejection"))
    });
    let mut writer = ResidentEventWriterRuntime::start(PathBuf::new(), Arc::new(Mutex::new(())), 4);
    writer
        .handle
        .submit(ResidentEvent::new(json!({"event":"resident_fatal_error"})));
    let report = writer.shutdown();
    assert_eq!(rx.try_iter().collect::<Vec<_>>(), [true]);
    assert_eq!(report["status"], "pass");
    assert_eq!(report["criticalDeliveryPassed"], false);
    assert_eq!(report["metrics"]["criticalDeliveryFailures"], 1);
    assert_eq!(report["metrics"]["droppedCount"], 1);
    assert_eq!(report["metrics"]["persistedCount"], 0);
    assert_eq!(report["metrics"]["queueBytes"], 0);
    super::super::set_event_log_sink(None);
}

#[test]
fn stop_survives_a_full_queue_and_does_not_report_delivery_before_drain() {
    let _guard = super::super::tests::event_test_guard();
    let (seen, received) = mpsc::channel();
    let (release, wait) = mpsc::sync_channel(1);
    let wait = Mutex::new(wait);
    super::super::set_checked_event_log_sink(move |event, critical| {
        assert!(critical);
        let id = event["id"].as_u64().unwrap();
        seen.send(id).unwrap();
        if id == 1 {
            wait.lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
        }
        Ok(())
    });
    let mut writer = ResidentEventWriterRuntime::start(PathBuf::new(), Arc::new(Mutex::new(())), 1);
    let event = |id| ResidentEvent::new(json!({"event":"runtime_reload_finished","id":id}));
    writer.handle.submit(event(1));
    assert_eq!(received.recv_timeout(Duration::from_secs(2)).unwrap(), 1);
    writer.handle.submit(event(2));
    assert_eq!(writer.metrics_snapshot()["queueDepth"], 1);
    let stop = writer.shutdown_until(Instant::now());
    release.send(()).unwrap();
    let drained = writer.wait_for_completion_until(deadline_after(Duration::from_secs(2)));
    super::super::set_event_log_sink(None);
    assert_eq!(stop["threadTimedOut"], true);
    assert_eq!(drained, Some(ResidentEventWriterExit::Completed));
    assert_eq!(stop["criticalDeliveryPassed"], false);
    assert_eq!(received.try_iter().collect::<Vec<_>>(), [2]);
    assert_eq!(writer.metrics_snapshot()["queueDepth"], 0);
    assert_eq!(writer.metrics_snapshot()["queueBytes"], 0);
    assert_eq!(writer.shutdown()["criticalDeliveryPassed"], true);
}

#[test]
fn dropping_runtime_unpublishes_only_its_writer_and_releases_channel() {
    let _guard = super::super::tests::event_test_guard();
    let start = || ResidentEventWriterRuntime::start(PathBuf::new(), Arc::new(Mutex::new(())), 2);
    let mut old = start();
    let completion = old.completion.take().unwrap();
    let mut replacement = start();
    drop(old);
    assert_eq!(
        completion.recv_timeout(Duration::from_secs(2)).unwrap(),
        ResidentEventWriterExit::Completed
    );
    let active = ACTIVE_EVENT_WRITER.get().unwrap().load_full().unwrap();
    assert!(Arc::ptr_eq(&active, &replacement.handle.inner));
    assert_eq!(replacement.shutdown()["status"], "pass");
}
