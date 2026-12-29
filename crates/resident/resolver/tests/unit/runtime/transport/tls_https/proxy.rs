use super::*;

#[tokio::test]
async fn idle_timer_waits_for_last_lease_and_rejects_admission_after_expiry() {
    let (tx, rx) = watch::channel(ProxyActivity::active());
    assert!(tx.send_if_modified(ProxyActivity::acquire));
    tx.send_modify(ProxyActivity::release);
    tx.send_modify(|state| state.idle_until = time::Instant::now() - IDLE);
    let idle = idle_or_closed(rx);
    tokio::pin!(idle);
    assert!(
        time::timeout(Duration::from_millis(5), &mut idle)
            .await
            .is_err()
    );
    tx.send_modify(ProxyActivity::release);
    assert!(!tx.borrow().expired());
    assert!(tx.send_if_modified(ProxyActivity::acquire));
    tx.send_modify(ProxyActivity::release);
    tx.send_modify(|state| state.idle_until = time::Instant::now());
    assert!(!tx.send_if_modified(ProxyActivity::acquire));
    time::timeout(Duration::from_secs(1), idle).await.unwrap();
}
