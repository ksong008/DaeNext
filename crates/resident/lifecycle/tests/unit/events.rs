use super::*;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};

static EVENT_TEST_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Serializes tests that mutate the global sink/policy singletons.
pub(super) fn event_test_guard() -> std::sync::MutexGuard<'static, ()> {
    EVENT_TEST_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap()
}

fn set_event_log_policy(policy: Option<ResidentEventLogPolicy>) {
    set_event_log_policies(policy, None);
}

#[test]
fn resident_event_log_policy_filters_and_dispatches_to_sink() {
    let _guard = event_test_guard();
    let dir = std::env::temp_dir().join(format!(
        "resident-event-log-test-{}-{}",
        std::process::id(),
        current_unix()
    ));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("events.jsonl");
    let lock = Mutex::new(());
    let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
    let sink_captured = Arc::clone(&captured);
    set_event_log_sink(Some(Arc::new(move |event| {
        sink_captured.lock().unwrap().push(event.clone());
    })));
    set_event_log_policy(Some(Arc::new(|event| ResidentEventLogDecision {
        persist: event.get("event").and_then(Value::as_str) != Some("drop"),
        level: Some("info".to_owned()),
        max_entries: 2,
        max_bytes: 4096,
    })));

    append_event(&path, &lock, json!({"event": "keep", "value": 1}));
    append_event(&path, &lock, json!({"event": "drop", "value": 2}));
    append_event(&path, &lock, json!({"event": "keep", "value": 3}));
    append_event(&path, &lock, json!({"event": "keep", "value": 4}));
    prune_resident_event_log_file_direct(&path).unwrap();

    let events = captured.lock().unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["value"], json!(1));
    assert_eq!(events[1]["value"], json!(3));
    assert_eq!(events[2]["value"], json!(4));
    assert_eq!(events[0]["residentLogLevel"], json!("info"));
    drop(events);

    clear_resident_event_log_file_direct(&path).unwrap();
    assert!(!path.exists());

    set_event_log_sink(None);
    set_event_log_policy(None);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn direct_fallback_serializes_concurrent_sink_dispatch() {
    let _guard = event_test_guard();
    let fallback_lock = Arc::new(Mutex::new(()));
    let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let maximum = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let sink_active = Arc::clone(&active);
    let sink_maximum = Arc::clone(&maximum);
    set_event_log_sink(Some(Arc::new(move |_| {
        let current = sink_active.fetch_add(1, Ordering::SeqCst) + 1;
        sink_maximum.fetch_max(current, Ordering::SeqCst);
        std::thread::sleep(std::time::Duration::from_millis(5));
        sink_active.fetch_sub(1, Ordering::SeqCst);
    })));

    let barrier = Arc::new(std::sync::Barrier::new(8));
    let threads = (0..8)
        .map(|index| {
            let fallback_lock = Arc::clone(&fallback_lock);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                persist_resident_event_direct(
                    &fallback_lock,
                    ResidentEvent::new(json!({"event": "fallback", "index": index})),
                    false,
                )
                .unwrap();
            })
        })
        .collect::<Vec<_>>();
    for thread in threads {
        thread.join().unwrap();
    }

    assert_eq!(maximum.load(Ordering::SeqCst), 1);
    set_event_log_sink(None);
}

#[test]
fn resident_events_preserve_lossless_events_when_policy_filters() {
    let _guard = event_test_guard();
    let dir = std::env::temp_dir().join(format!(
        "resident-event-lossless-test-{}-{}",
        std::process::id(),
        current_unix()
    ));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("events.jsonl");
    let lock = Mutex::new(());
    let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
    let sink_captured = Arc::clone(&captured);
    set_event_log_sink(Some(Arc::new(move |event| {
        sink_captured.lock().unwrap().push(event.clone());
    })));
    set_event_log_policy(Some(Arc::new(|_| ResidentEventLogDecision {
        persist: false,
        level: Some("debug".to_owned()),
        max_entries: 100,
        max_bytes: 4096,
    })));

    append_event(&path, &lock, json!({"event": "tcp_connection_finished"}));
    append_event(
        &path,
        &lock,
        json!({"event": "tcp_connection_failed", "error": "sample"}),
    );

    assert!(captured.lock().unwrap().is_empty());
    append_event(
        &path,
        &lock,
        json!({"event":"tcp_listener_readiness_failed"}),
    );
    let events = captured.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event"], json!("tcp_listener_readiness_failed"));
    assert_eq!(events[0]["lifecycleClass"], json!("error"));
    assert_eq!(events[0]["severity"], json!("error"));
    assert_eq!(events[0]["priority"], json!(90));
    assert_eq!(events[0]["residentLogLevel"], json!("debug"));
    assert!(!path.exists());

    set_event_log_sink(None);
    set_event_log_policy(None);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn resident_event_prefilter_skips_json_construction() {
    let _guard = event_test_guard();
    let path = std::env::temp_dir().join(format!(
        "resident-event-prefilter-test-{}-{}",
        std::process::id(),
        current_unix()
    ));
    let lock = Mutex::new(());
    let built = AtomicBool::new(false);
    set_event_log_policies(
        Some(Arc::new(|_| ResidentEventLogDecision::default())),
        Some(Arc::new(|metadata| {
            assert_eq!(metadata.name(), "udp_packet_finished");
            ResidentEventLogDecision {
                persist: false,
                level: Some("debug".to_owned()),
                max_entries: 100,
                max_bytes: 4096,
            }
        })),
    );

    append_event_with_metadata(
        &path,
        &lock,
        ResidentEventMetadata::new(ResidentEventKind::UdpPacketFinished).with_route_log_context(),
        || {
            built.store(true, Ordering::Relaxed);
            json!({"event": "udp_packet_finished"})
        },
    );

    assert!(!built.load(Ordering::Relaxed));
    assert!(!path.exists());
    set_event_log_policies(None, None);
}

#[test]
fn resident_events_bounded_writer_records_metrics_and_dispatches_to_sink_without_jsonl_file() {
    let _guard = event_test_guard();
    let dir = std::env::temp_dir().join(format!(
        "resident-event-writer-test-{}-{}",
        std::process::id(),
        current_unix()
    ));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("events.jsonl");
    let fallback_lock = Mutex::new(());
    let captured = Arc::new(Mutex::new(Vec::<Value>::new()));
    let sink_captured = Arc::clone(&captured);
    set_event_log_sink(Some(Arc::new(move |event| {
        sink_captured.lock().unwrap().push(event.clone());
    })));
    set_event_log_policy(None);
    let mut writer = ResidentEventWriterRuntime::start(path.clone(), Arc::new(Mutex::new(())), 64);

    append_event(
        &path,
        &fallback_lock,
        json!({"event": "tcp_worker_started"}),
    );
    append_event(
        &path,
        &fallback_lock,
        json!({"event": "tcp_connection_failed", "error": "sample"}),
    );
    let packet_event = ResidentEvent::new(json!({"event": "udp_packet_finished"}));
    assert_eq!(packet_event.class(), ResidentEventLifecycleClass::Packet);
    writer.prune().unwrap();
    let metrics = writer.metrics_snapshot();
    assert_eq!(metrics["owner"], "resident-event-writer");
    assert_eq!(metrics["queueCapacity"], 64);
    assert_eq!(metrics["persistedCount"], 2);
    assert_eq!(metrics["droppedCount"], 0);
    assert_eq!(metrics["lastWriteError"], Value::Null);
    let shutdown = writer.shutdown();
    assert_eq!(shutdown["status"], "pass");

    let events = captured.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["event"], json!("tcp_worker_started"));
    assert_eq!(events[1]["event"], json!("tcp_connection_failed"));
    assert_eq!(events[0]["eventSchemaVersion"], json!(1));
    assert_eq!(events[0]["lifecycleClass"], json!("startup"));
    assert_eq!(events[1]["lifecycleClass"], json!("error"));
    assert!(!path.exists());

    set_event_log_sink(None);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn tcp_completion_prefilter_respects_route_context_and_legacy_sinks() {
    let _guard = event_test_guard();
    set_event_log_policies(
        None,
        Some(Arc::new(|metadata| ResidentEventLogDecision {
            persist: !metadata.has_route_log_context(),
            level: Some("info".to_owned()),
            max_entries: 2,
            max_bytes: 4096,
        })),
    );
    for (kind, name) in [
        (
            ResidentEventKind::TcpConnectionFinished,
            "tcp_connection_finished",
        ),
        (
            ResidentEventKind::TcpConnectionBlocked,
            "tcp_connection_blocked",
        ),
    ] {
        let metadata = ResidentEventMetadata::new(kind);
        assert_eq!(metadata.name(), name);
        assert!(admit_event(metadata).is_some());
        assert!(admit_event(metadata.with_route_log_context()).is_none());
    }
    set_event_log_policies(None, None);
    assert!(matches!(
        admit_event(
            ResidentEventMetadata::new(ResidentEventKind::TcpConnectionFinished)
                .with_route_log_context()
        ),
        Some(ResidentEventAdmission::Legacy)
    ));
}

#[test]
fn registry_unique_and_filtered_contexts_never_build() {
    let _guard = event_test_guard();
    let unique: std::collections::HashSet<_> = EVENT_CODES.iter().collect();
    assert_eq!(unique.len(), 53);
    assert_eq!(unique.len(), EVENT_CODES.len());
    let ecs = ResidentEventMetadata::new(ResidentEventKind::DnsEcs)
        .spec()
        .unwrap();
    assert_eq!(
        (ecs.category, ecs.level, ecs.hidden),
        ("dns", "debug", false)
    );
    assert_eq!(size_of::<EventContext>(), 1);
    let mut hidden = 0;
    let mut flows = 0;
    for &name in EVENT_CODES {
        let spec = EventSpec::resolve(name, EventContext::Unknown).unwrap();
        hidden += usize::from(spec.hidden);
        flows += usize::from(spec.flow);
        assert_eq!(spec.code, name);
        assert!(["system", "health", "tcp", "udp", "dns"].contains(&spec.category));
    }
    assert_eq!((hidden, flows), (7, 8));
    set_event_log_policies(
        None,
        Some(Arc::new(|m| ResidentEventLogDecision {
            persist: matches!(m.spec().unwrap().level, "warn" | "error"),
            ..Default::default()
        })),
    );
    for (kind, ctx) in [
        (ResidentEventKind::DnsEcs, EventContext::Unknown),
        (
            ResidentEventKind::TcpConnectionFailed,
            EventContext::ClientCancel,
        ),
        (
            ResidentEventKind::UdpExchangeFailed,
            EventContext::PeerReset,
        ),
        (
            ResidentEventKind::UdpPacketDropped,
            EventContext::PolicyBlock,
        ),
    ] {
        append_event_with_metadata(
            Path::new("unused"),
            &Mutex::new(()),
            ResidentEventMetadata::new(kind).with_context(ctx),
            || panic!("filtered event built"),
        );
    }
    set_event_log_policies(None, None);
}
