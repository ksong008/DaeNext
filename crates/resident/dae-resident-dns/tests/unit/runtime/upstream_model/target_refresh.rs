use super::*;
use dae_resident_core::ResidentStopSignal;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn poisoned_receiver_is_taken_once_and_still_processes_refreshes() {
    let (owner, handle) = ResidentDnsTargetRefreshOwner::with_limits(1, 4);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = owner.receiver.lock().unwrap();
        panic!("injected receiver poison");
    }));
    let stop = ResidentStopSignal::shared();
    let task = tokio::spawn(owner.take_task(Arc::clone(&stop)).unwrap().unwrap());
    assert!(owner.take_task(Arc::clone(&stop)).unwrap().is_none());
    let cache = Arc::new(ResidentDnsResolvedTargetCache::new(Duration::from_secs(60)));
    cache.install_refresh_handle(handle);
    cache
        .seed(vec!["192.0.2.1:53".parse().unwrap()], Duration::ZERO)
        .await;
    cache
        .resolve(|_| async { Ok(resolved("192.0.2.2:53", Duration::from_secs(60))) })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        while cache.cached_addrs_for_test().unwrap()[0]
            != "192.0.2.2:53".parse::<SocketAddr>().unwrap()
        {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    stop.store(true, Ordering::Release);
    task.await.unwrap();
}

fn resolved(addr: &str, valid_for: Duration) -> ResolvedHostAddrs {
    ResolvedHostAddrs {
        addrs: vec![addr.parse().unwrap()],
        valid_for,
    }
}

#[tokio::test]
async fn stale_target_returns_before_the_single_background_refresh_completes() {
    let (owner, handle) = ResidentDnsTargetRefreshOwner::with_limits(1, 4);
    let cache = Arc::new(ResidentDnsResolvedTargetCache::new(Duration::from_secs(60)));
    cache.install_refresh_handle(handle);
    cache
        .seed(vec!["192.0.2.1:53".parse().unwrap()], Duration::ZERO)
        .await;
    let stop = ResidentStopSignal::shared();
    let task = tokio::spawn(owner.take_task(Arc::clone(&stop)).unwrap().unwrap());
    let release = Arc::new(tokio::sync::Notify::new());
    let calls = Arc::new(AtomicUsize::new(0));

    let stale = cache
        .resolve({
            let release = Arc::clone(&release);
            let calls = Arc::clone(&calls);
            move |_| async move {
                calls.fetch_add(1, Ordering::Relaxed);
                release.notified().await;
                Ok(resolved("192.0.2.2:53", Duration::from_secs(60)))
            }
        })
        .await
        .unwrap();
    assert_eq!(stale.as_slice()[0], "192.0.2.1:53".parse().unwrap());

    tokio::task::yield_now().await;
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    release.notify_one();
    for _ in 0..20 {
        if cache
            .cached_addrs_for_test()
            .is_some_and(|addrs| addrs[0] == "192.0.2.2:53".parse::<SocketAddr>().unwrap())
        {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        cache.cached_addrs_for_test().unwrap()[0],
        "192.0.2.2:53".parse().unwrap()
    );
    stop.store(true, Ordering::Release);
    task.await.unwrap();
}

#[tokio::test]
async fn stale_failure_waits_for_the_existing_background_refresh() {
    let (owner, handle) = ResidentDnsTargetRefreshOwner::with_limits(1, 4);
    let cache = Arc::new(ResidentDnsResolvedTargetCache::new(Duration::from_secs(60)));
    cache.install_refresh_handle(handle);
    cache
        .seed(vec!["192.0.2.14:53".parse().unwrap()], Duration::ZERO)
        .await;
    let stop = ResidentStopSignal::shared();
    let owner_task = tokio::spawn(owner.take_task(Arc::clone(&stop)).unwrap().unwrap());
    let background_started = Arc::new(tokio::sync::Notify::new());
    let release_background = Arc::new(tokio::sync::Notify::new());
    let stale = cache
        .resolve({
            let background_started = Arc::clone(&background_started);
            let release_background = Arc::clone(&release_background);
            move |_| async move {
                background_started.notify_one();
                release_background.notified().await;
                Ok(resolved("192.0.2.15:53", Duration::from_secs(60)))
            }
        })
        .await
        .unwrap();
    background_started.notified().await;

    let forced_calls = Arc::new(AtomicUsize::new(0));
    let feedback_task = tokio::spawn({
        let cache = Arc::clone(&cache);
        let forced_calls = Arc::clone(&forced_calls);
        async move {
            cache
                .refresh_after_stale_failure(&stale, move |_| async move {
                    forced_calls.fetch_add(1, Ordering::Relaxed);
                    Ok(resolved("192.0.2.16:53", Duration::from_secs(60)))
                })
                .await
        }
    });
    tokio::task::yield_now().await;
    assert!(!feedback_task.is_finished());
    assert_eq!(forced_calls.load(Ordering::Relaxed), 0);

    release_background.notify_one();
    feedback_task.await.unwrap().unwrap();
    assert_eq!(forced_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        cache.cached_addrs_for_test().unwrap()[0],
        "192.0.2.15:53".parse().unwrap()
    );
    stop.store(true, Ordering::Release);
    owner_task.await.unwrap();
}

#[tokio::test]
async fn stopping_refresh_owner_releases_stale_failure_waiters() {
    let (owner, handle) = ResidentDnsTargetRefreshOwner::with_limits(1, 4);
    let cache = Arc::new(ResidentDnsResolvedTargetCache::new(Duration::from_secs(60)));
    cache.install_refresh_handle(handle);
    cache
        .seed(vec!["192.0.2.17:53".parse().unwrap()], Duration::ZERO)
        .await;
    let stop = ResidentStopSignal::shared();
    let owner_task = tokio::spawn(owner.take_task(Arc::clone(&stop)).unwrap().unwrap());
    let background_started = Arc::new(tokio::sync::Notify::new());
    let stale = cache
        .resolve({
            let background_started = Arc::clone(&background_started);
            move |_| async move {
                background_started.notify_one();
                std::future::pending::<Result<ResolvedHostAddrs, String>>().await
            }
        })
        .await
        .unwrap();
    background_started.notified().await;
    let feedback_task = tokio::spawn({
        let cache = Arc::clone(&cache);
        async move {
            cache
                .refresh_after_stale_failure(&stale, |_| async {
                    Err("refresh owner stopped".to_owned())
                })
                .await
        }
    });
    tokio::task::yield_now().await;
    assert!(!feedback_task.is_finished());

    stop.store(true, Ordering::Release);
    owner_task.await.unwrap();
    assert_eq!(
        time::timeout(Duration::from_secs(1), feedback_task)
            .await
            .expect("stale failure waiter remained blocked after owner stop")
            .unwrap()
            .unwrap_err(),
        "refresh owner stopped"
    );
}
