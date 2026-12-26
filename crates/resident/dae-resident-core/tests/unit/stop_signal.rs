use std::time::Duration;

use super::*;

#[tokio::test(flavor = "current_thread")]
async fn stop_signal_broadcasts_without_periodic_polling() {
    let stop = ResidentStopSignal::shared();
    let mut waiters = Vec::new();
    for _ in 0..32 {
        let mut listener = stop.listener();
        waiters.push(tokio::spawn(async move { listener.cancelled().await }));
    }

    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(waiters.iter().all(|waiter| !waiter.is_finished()));

    stop.store(true, Ordering::Relaxed);
    for waiter in waiters {
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("stop listener timeout")
            .unwrap();
    }
    assert!(stop.load(Ordering::Relaxed));
}

#[tokio::test(flavor = "current_thread")]
async fn late_stop_listener_observes_existing_request() {
    let stop = ResidentStopSignal::shared();
    stop.store(true, Ordering::Release);
    let mut listener = stop.listener();
    tokio::time::timeout(Duration::from_millis(20), listener.cancelled())
        .await
        .expect("late listener must observe the stop request");
}

#[tokio::test(flavor = "current_thread")]
async fn scoped_future_is_cancelled_by_stop_signal() {
    let stop = ResidentStopSignal::shared();
    let task_stop = Arc::clone(&stop);
    let task = tokio::spawn(async move {
        run_until_resident_stop(&task_stop, std::future::pending::<()>()).await
    });

    stop.store(true, Ordering::Release);

    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("scoped future cancellation timeout")
            .unwrap(),
        None
    );
}

#[tokio::test(flavor = "current_thread")]
async fn stopped_scope_does_not_poll_a_ready_future() {
    let stop = ResidentStopSignal::shared();
    stop.store(true, Ordering::Release);

    assert_eq!(run_until_resident_stop(&stop, async { 7 }).await, None);
}
