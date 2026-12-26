use super::*;

#[test]
fn direct_worker_reclaim_acknowledgement_shares_the_wait_mutex() {
    let reclaim = Arc::new(AllocatorWorkerReclaim::default());
    reclaim.desired_epoch.store(1, Ordering::Release);
    let worker = Arc::new(AllocatorWorkerState::new(AllocatorWorkerKind::Http, 0));
    let polling_reclaim = Arc::clone(&reclaim);
    let polling_worker = Arc::clone(&worker);
    let guard = reclaim.wait_lock.lock().unwrap();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let polling = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        polling_worker.poll(&polling_reclaim);
        done_tx.send(()).unwrap();
    });
    started_rx.recv().unwrap();
    let premature = done_rx.recv_timeout(Duration::from_millis(25)).is_ok();
    let (guard, timeout) = reclaim
        .waiter
        .wait_timeout_while(guard, Duration::from_secs(2), |_| {
            worker.acknowledged_epoch.load(Ordering::Acquire) < 1
        })
        .unwrap();
    drop(guard);
    polling.join().unwrap();
    assert!(!premature, "worker acknowledgement bypassed the wait mutex");
    assert!(
        !timeout.timed_out(),
        "acknowledgement notification was lost"
    );
}
