use super::*;
use std::time::Duration;

#[test]
fn poisoned_shutdown_sender_still_stops_owner_and_allows_stop_retry() {
    let (owner, thread) = start_xhttp_xmux_generation_owner(982_714, 1024 * 1024, 1).unwrap();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = owner.owner.shutdown.lock().unwrap();
        panic!("injected shutdown poison");
    }));
    let first = stop_xhttp_xmux_generation_owner(&owner, Duration::from_secs(1));
    assert!(!first.cleanup_timed_out);
    thread.join().unwrap();
    let retry = stop_xhttp_xmux_generation_owner(&owner, Duration::from_millis(20));
    assert!(owner.owner.closing.load(Ordering::Acquire));
    assert_eq!(retry.h2.clients + retry.h3.clients, 0);
    assert!(cleanup_lock(&owner.owner.shutdown).is_none());
}

#[test]
fn selection_counts_busy_clients_and_excludes_retired_ones() {
    let clients = [
        xmux_usage(1, None),
        xmux_usage(1, None),
        xmux_usage(1, None),
    ];
    clients[0].open_usage.store(1, Ordering::Release);
    clients[1].retire_physical();
    let select = || select_available_client(&clients, 1, |c| c.reusable(1).then_some(c.as_ref()));
    assert_eq!(select(), (2, Some(2)));
    clients[2].open_usage.store(1, Ordering::Release);
    assert_eq!(select(), (2, None));
    let mut left = 1;
    clients[2].consume_reuse(&mut left);
    assert_eq!(left, 0);
    assert_eq!(select(), (1, None));
}

fn xmux_usage(left_requests: i32, unreusable_at: Option<Instant>) -> Arc<XhttpXmuxUsage> {
    Arc::new(XhttpXmuxUsage {
        pending: None,
        open_usage: AtomicI32::new(0),
        left_requests: AtomicI32::new(left_requests),
        accepting_requests: AtomicBool::new(true),
        unreusable_at,
        state_signal: XhttpXmuxStateSignal::new(),
        release_reaper: OnceLock::new(),
    })
}

#[test]
fn xhttp_xmux_packet_up_uses_official_left_request_switch_boundary() {
    let handle = XhttpXmuxRequestHandle {
        usage: xmux_usage(2, None),
    };

    assert!(handle.use_for_packet_up_post());
    assert_eq!(handle.usage.left_requests.load(Ordering::Acquire), 1);
    assert!(!handle.use_for_packet_up_post());
    assert_eq!(handle.usage.left_requests.load(Ordering::Acquire), 0);
}

#[test]
fn xhttp_xmux_packet_up_switches_when_client_is_past_reusable_deadline() {
    let handle = XhttpXmuxRequestHandle {
        usage: xmux_usage(10, Some(Instant::now() - Duration::from_secs(1))),
    };

    assert!(!handle.use_for_packet_up_post());
    assert_eq!(handle.usage.left_requests.load(Ordering::Acquire), 9);
}

#[test]
fn xhttp_xmux_request_handle_does_not_extend_open_usage_lease() {
    let usage = xmux_usage(4, None);
    assert_eq!(usage.open_usage.load(Ordering::Acquire), 0);

    let handle = {
        let lease = XhttpXmuxClientLease::open(Arc::clone(&usage));
        assert_eq!(usage.open_usage.load(Ordering::Acquire), 1);
        let handle = lease.request_handle();
        assert!(handle.use_for_packet_up_post());
        handle
    };

    assert_eq!(usage.open_usage.load(Ordering::Acquire), 0);
    assert_eq!(handle.usage.left_requests.load(Ordering::Acquire), 3);
}

#[test]
fn xhttp_xmux_independent_leases_balance_open_usage() {
    let usage = xmux_usage(4, None);
    let first = XhttpXmuxClientLease::open(Arc::clone(&usage));
    let second = first.independent_lease();

    assert_eq!(usage.open_usage.load(Ordering::Acquire), 2);
    assert!(!can_release_retiring_owner(
        usage.open_usage.load(Ordering::Acquire)
    ));
    drop(first);
    assert_eq!(usage.open_usage.load(Ordering::Acquire), 1);
    assert!(!can_release_retiring_owner(
        usage.open_usage.load(Ordering::Acquire)
    ));
    drop(second);
    assert_eq!(usage.open_usage.load(Ordering::Acquire), 0);
    assert!(can_release_retiring_owner(
        usage.open_usage.load(Ordering::Acquire)
    ));
}

#[test]
fn xhttp_xmux_retired_physical_is_not_reused_for_packet_up() {
    let usage = xmux_usage(4, None);
    let lease = XhttpXmuxClientLease::open(Arc::clone(&usage));
    let request = lease.request_handle();

    lease.retire_physical();

    assert!(!usage.accepting_requests.load(Ordering::Acquire));
    assert!(!request.use_for_packet_up_post());
    assert_eq!(usage.left_requests.load(Ordering::Acquire), 3);
}

#[test]
fn xhttp_xmux_retired_physical_reaps_after_its_last_lease() {
    let usage = xmux_usage(1, None);
    let lease = XhttpXmuxClientLease::open(Arc::clone(&usage));
    let request = lease.request_handle();
    let reaped = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reaped_by_callback = Arc::clone(&reaped);
    lease.install_release_reaper(Arc::new(move || {
        reaped_by_callback.fetch_add(1, Ordering::AcqRel);
    }));

    assert!(!request.use_for_packet_up_post());
    assert_eq!(reaped.load(Ordering::Acquire), 0);
    drop(lease);
    assert_eq!(reaped.load(Ordering::Acquire), 1);
}

#[test]
fn xhttp_xmux_runtime_follows_the_normalized_worker_count() {
    let current_generation = fastrand::u64(..);
    let (current, current_thread) =
        start_xhttp_xmux_generation_owner(current_generation, 1024 * 1024, 1).unwrap();
    let current_metrics = current.metrics_snapshot();
    assert_eq!(current_metrics["executor"], "current-thread");
    assert_eq!(current_metrics["runtimeWorkerThreads"], 1);
    assert_eq!(
        current_metrics["persistentRuntime"],
        "dedicated-current-thread"
    );
    assert!(
        shutdown_xhttp_xmux_generation_owner(&current, current_thread, Duration::from_secs(1),)
            .owner_thread_joined
    );

    let multi_generation = current_generation.wrapping_add(1);
    let (multi, multi_thread) =
        start_xhttp_xmux_generation_owner(multi_generation, 1024 * 1024, 2).unwrap();
    let multi_metrics = multi.metrics_snapshot();
    assert_eq!(multi_metrics["executor"], "multi-thread");
    assert_eq!(multi_metrics["runtimeWorkerThreads"], 2);
    assert_eq!(multi_metrics["persistentRuntime"], "dedicated-multi-thread");
    assert!(
        shutdown_xhttp_xmux_generation_owner(&multi, multi_thread, Duration::from_secs(1),)
            .owner_thread_joined
    );
}
