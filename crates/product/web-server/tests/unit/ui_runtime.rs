use super::*;
use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;

#[derive(Debug, Default)]
struct TestReclaimHooks {
    requested: AtomicUsize,
    released_caches: AtomicUsize,
    remaining_flush_errors: AtomicUsize,
}

impl ProductUiReclaimHooks for TestReclaimHooks {
    fn bind_control_plane_thread(&self) -> Result<Option<u32>, String> {
        Ok(None)
    }

    fn flush_current_thread_cache(&self) -> io::Result<()> {
        if self
            .remaining_flush_errors
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                remaining.checked_sub(1)
            })
            .is_ok()
        {
            Err(io::Error::other("injected cache flush error"))
        } else {
            Ok(())
        }
    }

    fn request_control_plane_reclaim(&self) -> Value {
        self.requested.fetch_add(1, Ordering::Relaxed);
        json!({"status": "requested"})
    }

    fn release_idle_caches(&self) {
        self.released_caches.fetch_add(1, Ordering::Relaxed);
    }
}

fn request(page_id: &str) -> HttpRequest {
    HttpRequest {
        method: "POST".to_owned(),
        path: "/api/ui/session".to_owned(),
        query: HashMap::new(),
        headers: HashMap::from([(PRODUCT_UI_PAGE_HEADER.to_owned(), page_id.to_owned())]),
        body: Vec::new(),
    }
}

fn headerless_request() -> HttpRequest {
    HttpRequest {
        method: "GET".to_owned(),
        path: "/api/runtime/overview".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: Vec::new(),
    }
}

#[test]
fn sessions_are_bounded_globally_and_per_user() {
    let runtime = ProductUiRuntime::new(2, 1, Duration::from_secs(10));
    runtime.touch(1, &request("aaaaaaaaaaaaaaaa")).unwrap();
    assert_eq!(
        runtime
            .touch(1, &request("bbbbbbbbbbbbbbbb"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
    runtime.touch(2, &request("cccccccccccccccc")).unwrap();
    assert_eq!(
        runtime
            .touch(3, &request("dddddddddddddddd"))
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn close_hint_waits_for_the_stream_owner() {
    let runtime = Arc::new(ProductUiRuntime::new(4, 2, Duration::from_secs(10)));
    let request = request("aaaaaaaaaaaaaaaa");
    runtime.touch(1, &request).unwrap();
    let stream = runtime.open_stream(1, &request).unwrap().unwrap();
    assert!(runtime.close_hint(1, &request).unwrap());
    assert_eq!(runtime.snapshot()["sessionsActive"], json!(1));
    drop(stream);
    assert_eq!(runtime.snapshot()["sessionsActive"], json!(0));
    assert_eq!(runtime.snapshot()["drainEpoch"], json!(1));
}

#[test]
fn expired_session_is_removed_without_a_close_hint() {
    let runtime = ProductUiRuntime::new(4, 2, Duration::from_secs(1));
    let now = Instant::now();
    runtime.touch_page(1, "aaaaaaaaaaaaaaaa", now).unwrap();
    runtime.sweep_at(now + Duration::from_secs(2));
    assert_eq!(runtime.snapshot()["sessionsActive"], json!(0));
}

#[test]
fn drained_workers_acknowledge_before_scoped_reclaim_is_coordinated() {
    let hooks = Arc::new(TestReclaimHooks::default());
    let runtime = Arc::new(ProductUiRuntime::with_reclaim_hooks(
        4,
        2,
        Duration::from_secs(10),
        hooks.clone(),
    ));
    let metrics = ProductHttpMetrics::default();
    let mut first = runtime.register_reclaim_worker();
    let mut second = runtime.register_reclaim_worker();
    let request = request("aaaaaaaaaaaaaaaa");
    runtime.touch(1, &request).unwrap();
    runtime.close_hint(1, &request).unwrap();

    runtime.maintain(&metrics, &mut first);
    assert_eq!(runtime.snapshot()["reclaim"]["completedTotal"], json!(0));
    runtime.maintain(&metrics, &mut second);

    let reclaim = &runtime.snapshot()["reclaim"];
    assert_eq!(reclaim["completedTotal"], json!(1));
    assert_eq!(reclaim["expectedWorkers"], json!(2));
    assert_eq!(reclaim["acknowledgedWorkers"], json!(2));
    assert_eq!(reclaim.pointer("/last/status"), Some(&json!("requested")));
    assert_eq!(hooks.requested.load(Ordering::Relaxed), 1);
    assert_eq!(hooks.released_caches.load(Ordering::Relaxed), 1);
}

#[test]
fn scoped_reclaim_retries_flush_with_a_bounded_budget() {
    for (errors, status, requests, attempts) in [(1, "requested", 1, 1), (4, "partial", 0, 3)] {
        let hooks = Arc::new(TestReclaimHooks {
            remaining_flush_errors: AtomicUsize::new(errors),
            ..TestReclaimHooks::default()
        });
        let runtime = Arc::new(ProductUiRuntime::with_default_reclaim_hooks(hooks.clone()));
        let metrics = ProductHttpMetrics::default();
        let mut worker = runtime.register_reclaim_worker();
        let request = request("aaaaaaaaaaaaaaaa");
        runtime.touch(1, &request).unwrap();
        runtime.close_hint(1, &request).unwrap();
        runtime.maintain(&metrics, &mut worker);
        assert_eq!(hooks.requested.load(Ordering::Relaxed), 0);
        assert_eq!(runtime.snapshot()["reclaim"]["acknowledgedWorkers"], 0);
        let now = Instant::now();
        for seconds in 1..=4 {
            worker.poll_at(&runtime, &metrics, now + Duration::from_secs(seconds));
        }
        let reclaim = &runtime.snapshot()["reclaim"];
        assert_eq!(reclaim["last"]["status"], status);
        assert_eq!(reclaim["flushAttemptFailuresTotal"], attempts);
        assert_eq!(reclaim["completedTotal"], 1);
        assert_eq!(hooks.requested.load(Ordering::Relaxed), requests);
    }
}

#[test]
fn headerless_control_requests_trigger_one_coalesced_idle_reclaim() {
    let hooks = Arc::new(TestReclaimHooks::default());
    let runtime = Arc::new(ProductUiRuntime::with_reclaim_hooks(
        4,
        2,
        Duration::from_secs(10),
        hooks.clone(),
    ));
    let metrics = ProductHttpMetrics::default();
    let mut first = runtime.register_reclaim_worker();
    let mut second = runtime.register_reclaim_worker();
    let lease = runtime.request_lease(&headerless_request()).unwrap();
    assert_eq!(runtime.snapshot()["headerlessRequestsActive"], json!(1));
    drop(lease);
    assert_eq!(runtime.snapshot()["headerlessDrainEpoch"], json!(1));
    runtime
        .headerless_reclaim_activity
        .lock()
        .unwrap()
        .idle_since = Some(Instant::now() - PRODUCT_UI_HEADERLESS_RECLAIM_QUIET);

    runtime.maintain(&metrics, &mut first);
    runtime.maintain(&metrics, &mut second);

    let snapshot = runtime.snapshot();
    assert_eq!(snapshot["reclaimHeaderlessDrainEpoch"], json!(1));
    assert_eq!(snapshot["reclaim"]["completedTotal"], json!(1));
    assert_eq!(hooks.requested.load(Ordering::Relaxed), 1);
}

#[test]
fn next_maintenance_ignores_live_stream_and_disarms_after_last_ack() {
    let runtime = Arc::new(ProductUiRuntime::default());
    let metrics = ProductHttpMetrics::default();
    let mut first = runtime.register_reclaim_worker();
    let mut second = runtime.register_reclaim_worker();
    let page = request("aaaaaaaaaaaaaaaa");
    let queue = Arc::new(crate::ProductHttpJobQueue::<usize>::new(1));
    let wake = std::task::Waker::from(queue.clone());
    first.set_waker(wake.clone());
    second.set_waker(wake);
    assert_eq!(runtime.next_maintenance(&metrics), None);
    runtime.touch(1, &page).unwrap();
    let expiry = runtime.next_maintenance(&metrics).unwrap();
    assert!(expiry > Instant::now());
    let lease = runtime.open_stream(1, &page).unwrap();
    assert_eq!(runtime.next_maintenance(&metrics), None);
    runtime.close_hint(1, &page).unwrap();
    drop(lease);
    runtime.maintain(&metrics, &mut first);
    let deadline = runtime.next_maintenance(&metrics).unwrap();
    assert!(deadline <= Instant::now() + Duration::from_secs(1));
    assert!(first.next_poll().is_none());
    assert!(second.next_poll().is_some());
    let mut epoch = 0;
    assert!(
        queue
            .receive_until(&mut epoch, Some(Instant::now()))
            .is_err()
    );
    assert_eq!(epoch, 1);
    second.poll(&runtime, &metrics);
    assert!(second.next_poll().is_none());
    assert!(runtime.next_maintenance(&metrics).is_none());
    assert_eq!(runtime.snapshot()["reclaim"]["acknowledgedWorkers"], 2);
}

#[test]
fn quiet_and_flush_retry_deadlines_are_finite() {
    let hooks = Arc::new(TestReclaimHooks {
        remaining_flush_errors: AtomicUsize::new(8),
        ..Default::default()
    });
    let runtime = Arc::new(ProductUiRuntime::with_default_reclaim_hooks(hooks.clone()));
    let metrics = ProductHttpMetrics::default();
    let mut worker = runtime.register_reclaim_worker();
    let start = Instant::now();
    drop(runtime.request_lease(&headerless_request()));
    assert!(
        runtime.next_maintenance(&metrics).unwrap() >= start + PRODUCT_UI_HEADERLESS_RECLAIM_QUIET
    );
    runtime
        .headerless_reclaim_activity
        .lock()
        .unwrap()
        .idle_since = Some(start - Duration::from_secs(1));
    runtime.maintain(&metrics, &mut worker);
    let retry = worker.next_poll().unwrap();
    assert!(retry >= start + Duration::from_millis(200));
    worker.poll_at(&runtime, &metrics, retry);
    worker.poll_at(&runtime, &metrics, retry + Duration::from_millis(200));
    assert!(worker.next_poll().is_none());
    assert_eq!(hooks.remaining_flush_errors.load(Ordering::Relaxed), 5);
    assert_eq!(runtime.next_maintenance(&metrics), None);
}
