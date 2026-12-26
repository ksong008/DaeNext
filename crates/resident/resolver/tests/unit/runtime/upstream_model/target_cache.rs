use super::test_support::DNS_UPSTREAM_REFRESH_TEST_INTERVAL;
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn resolved(addr: &str, valid_for: Duration) -> ResolvedHostAddrs {
    ResolvedHostAddrs {
        addrs: vec![addr.parse().unwrap()],
        valid_for,
    }
}

#[tokio::test]
async fn expired_target_cache_refreshes_and_replaces_addresses_without_an_owner() {
    let cache = Arc::new(ResidentDnsResolvedTargetCache::new(
        DNS_UPSTREAM_REFRESH_TEST_INTERVAL,
    ));
    let calls = Arc::new(AtomicUsize::new(0));
    let first = cache
        .resolve({
            let calls = Arc::clone(&calls);
            move |_| async move {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(resolved("192.0.2.1:53", Duration::ZERO))
            }
        })
        .await
        .unwrap();
    let second = cache
        .resolve({
            let calls = Arc::clone(&calls);
            move |_| async move {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(resolved("192.0.2.2:53", Duration::from_secs(60)))
            }
        })
        .await
        .unwrap();

    assert_eq!(first.as_slice()[0], "192.0.2.1:53".parse().unwrap());
    assert_eq!(second.as_slice()[0], "192.0.2.2:53".parse().unwrap());
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn refresh_failure_temporarily_reuses_stale_addresses() {
    let cache = Arc::new(ResidentDnsResolvedTargetCache::seeded(
        vec!["192.0.2.3:53".parse().unwrap()],
        Duration::ZERO,
    ));
    let addrs = cache
        .resolve(|_| async { Err("injected resolver failure".to_owned()) })
        .await
        .unwrap();
    assert_eq!(addrs.as_slice()[0], "192.0.2.3:53".parse().unwrap());
}

#[tokio::test]
async fn initial_refresh_failure_is_reported_without_stale_addresses() {
    let cache = Arc::new(ResidentDnsResolvedTargetCache::new(Duration::from_secs(60)));
    let err = cache
        .resolve(|_| async { Err("injected initial resolver failure".to_owned()) })
        .await
        .unwrap_err();
    assert_eq!(err, "injected initial resolver failure");
}

#[tokio::test]
async fn concurrent_initial_refreshes_share_one_resolution() {
    let cache = Arc::new(ResidentDnsResolvedTargetCache::new(Duration::from_secs(60)));
    let calls = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let cache = Arc::clone(&cache);
        let calls = Arc::clone(&calls);
        tasks.push(tokio::spawn(async move {
            cache
                .resolve(move |_| async move {
                    calls.fetch_add(1, Ordering::Relaxed);
                    time::sleep(Duration::from_millis(10)).await;
                    Ok(resolved("192.0.2.4:53", Duration::from_secs(60)))
                })
                .await
                .unwrap()
        }));
    }

    for task in tasks {
        assert_eq!(
            task.await.unwrap().as_slice()[0],
            "192.0.2.4:53".parse().unwrap()
        );
    }
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn stale_failure_cannot_invalidate_a_newer_published_epoch() {
    let cache = Arc::new(ResidentDnsResolvedTargetCache::seeded(
        vec!["192.0.2.5:53".parse().unwrap()],
        Duration::ZERO,
    ));
    let stale = ResidentDnsResolvedTargetCache::snapshot(
        cache.cached_entry().expect("seeded cache entry"),
        true,
    );
    cache.complete_background_refresh(Ok(resolved("192.0.2.6:53", Duration::from_secs(60))));
    let calls = Arc::new(AtomicUsize::new(0));

    cache
        .refresh_after_stale_failure(&stale, {
            let calls = Arc::clone(&calls);
            move |_| async move {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(resolved("192.0.2.7:53", Duration::from_secs(60)))
            }
        })
        .await
        .unwrap();

    assert_eq!(calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        cache.cached_addrs_for_test().unwrap()[0],
        "192.0.2.6:53".parse().unwrap()
    );
}

#[tokio::test]
async fn concurrent_stale_failures_share_one_forced_refresh() {
    let cache = Arc::new(ResidentDnsResolvedTargetCache::seeded(
        vec!["192.0.2.8:53".parse().unwrap()],
        Duration::ZERO,
    ));
    let stale = ResidentDnsResolvedTargetCache::snapshot(
        cache.cached_entry().expect("seeded cache entry"),
        true,
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..16 {
        let cache = Arc::clone(&cache);
        let stale = stale.clone();
        let calls = Arc::clone(&calls);
        tasks.push(tokio::spawn(async move {
            cache
                .refresh_after_stale_failure(&stale, move |_| async move {
                    calls.fetch_add(1, Ordering::Relaxed);
                    time::sleep(Duration::from_millis(10)).await;
                    Ok(resolved("192.0.2.9:53", Duration::from_secs(60)))
                })
                .await
        }));
    }

    for task in tasks {
        task.await.unwrap().unwrap();
    }
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        cache.cached_addrs_for_test().unwrap()[0],
        "192.0.2.9:53".parse().unwrap()
    );
}

#[tokio::test]
async fn failed_forced_refresh_retains_evidence_without_reusing_dead_stale_addresses() {
    let cache = Arc::new(ResidentDnsResolvedTargetCache::seeded(
        vec!["192.0.2.10:53".parse().unwrap()],
        Duration::ZERO,
    ));
    let stale = ResidentDnsResolvedTargetCache::snapshot(
        cache.cached_entry().expect("seeded cache entry"),
        true,
    );
    let error = cache
        .refresh_after_stale_failure(&stale, |_| async {
            Err("injected forced refresh failure".to_owned())
        })
        .await
        .unwrap_err();
    assert_eq!(error, "injected forced refresh failure");
    assert_eq!(
        cache.cached_addrs_for_test().unwrap()[0],
        "192.0.2.10:53".parse().unwrap()
    );

    let calls = Arc::new(AtomicUsize::new(0));
    let retry = cache
        .resolve({
            let calls = Arc::clone(&calls);
            move |_| async move {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(resolved("192.0.2.11:53", Duration::from_secs(60)))
            }
        })
        .await;
    assert!(retry.is_err());
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn forced_refresh_respects_absolute_deadline_and_keeps_old_target_unusable() {
    let cache = Arc::new(ResidentDnsResolvedTargetCache::new(Duration::from_secs(2)));
    cache
        .seed(vec!["192.0.2.17:53".parse().unwrap()], Duration::ZERO)
        .await;
    let stale = cache
        .resolve(|_| async { Err("background refresh not used".to_owned()) })
        .await
        .unwrap();
    let deadline = time::Instant::now() + Duration::from_millis(10);
    let error = cache
        .refresh_after_stale_failure_and_resolve(&stale, deadline, |_| async {
            time::sleep(Duration::from_secs(1)).await;
            Ok(resolved("192.0.2.18:53", Duration::from_secs(60)))
        })
        .await
        .unwrap_err();
    assert_eq!(error, ResidentDnsTargetRefreshError::Deadline);

    let calls = Arc::new(AtomicUsize::new(0));
    let retry = cache
        .resolve({
            let calls = Arc::clone(&calls);
            move |_| async move {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(resolved("192.0.2.19:53", Duration::from_secs(60)))
            }
        })
        .await;
    assert!(retry.is_err());
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn fresh_snapshot_target_failure_forces_one_refresh() {
    let cache = Arc::new(ResidentDnsResolvedTargetCache::seeded(
        vec!["192.0.2.12:53".parse().unwrap()],
        Duration::from_secs(60),
    ));
    let fresh = cache
        .resolve(|_| async { Err("fresh resolver must not run".to_owned()) })
        .await
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    cache
        .refresh_after_stale_failure(&fresh, {
            let calls = Arc::clone(&calls);
            move |_| async move {
                calls.fetch_add(1, Ordering::Relaxed);
                Ok(resolved("192.0.2.13:53", Duration::from_secs(60)))
            }
        })
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        cache.cached_addrs_for_test().unwrap()[0],
        "192.0.2.13:53".parse().unwrap()
    );
}
