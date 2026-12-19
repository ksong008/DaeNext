use std::time::Duration;
use tokio::sync::oneshot;

use super::*;

#[tokio::test]
async fn runtime_reaper_is_bounded_and_releases_capacity() {
    let mut reaper = UdpSessionReaper::new(1);
    reaper
        .retire(tokio::spawn(async {
            time::sleep(Duration::from_millis(5)).await;
        }))
        .unwrap();
    let rejected = reaper.retire(tokio::spawn(async {})).unwrap_err();
    rejected.abort();
    let _ = rejected.await;

    assert_eq!(reaper.join_next().await, Some(false));
    assert!(reaper.has_capacity());
    assert!(reaper.is_empty());
}

#[tokio::test]
async fn shutdown_reaper_aborts_tasks_at_one_shared_deadline() {
    let mut reaper = UdpSessionReaper::new(1);
    reaper.retire_for_shutdown(tokio::spawn(std::future::pending::<()>()));
    reaper.retire_for_shutdown(tokio::spawn(async {}));

    let (joined, failed, timed_out) = reaper
        .join_until_deadline(time::Instant::now() + Duration::from_millis(10))
        .await;
    assert_eq!(joined, 1);
    assert_eq!(failed, 0);
    assert_eq!(timed_out, 1);
    assert!(reaper.is_empty());
}

#[tokio::test]
async fn dropping_reaper_aborts_tracked_tasks() {
    struct DropSignal(Option<oneshot::Sender<()>>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            let _ = self.0.take().expect("drop signal sender").send(());
        }
    }

    let (signal_tx, signal_rx) = oneshot::channel();
    let handle = tokio::spawn(async move {
        let _signal = DropSignal(Some(signal_tx));
        std::future::pending::<()>().await;
    });
    let mut reaper = UdpSessionReaper::new(1);
    reaper.retire(handle).unwrap();

    drop(reaper);

    assert!(
        time::timeout(Duration::from_secs(1), signal_rx)
            .await
            .is_ok()
    );
}
