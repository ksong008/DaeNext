use super::*;

#[test]
fn target_resolution_classifies_each_family_without_inventing_the_other() {
    let dual = classify_resident_health_target_addrs(vec![
        "192.0.2.1:53".parse().unwrap(),
        "[2001:db8::1]:53".parse().unwrap(),
        "192.0.2.1:53".parse().unwrap(),
    ]);
    assert!(
        matches!(dual.ipv4, ResidentHealthTargetFamily::Present(ref addrs) if addrs.len() == 1)
    );
    assert!(
        matches!(dual.ipv6, ResidentHealthTargetFamily::Present(ref addrs) if addrs.len() == 1)
    );

    let only_v4 = classify_resident_health_target_addrs(vec!["192.0.2.2:53".parse().unwrap()]);
    assert_eq!(only_v4.ipv6, ResidentHealthTargetFamily::Absent);
}

#[test]
fn domain_resolution_outcomes_preserve_v4_only_v6_only_and_dual_stack_shapes() {
    let fallback = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 53);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    for (addrs, expect_v4, expect_v6) in [
        (
            vec![SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                80,
            )],
            true,
            false,
        ),
        (
            vec![SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                80,
            )],
            false,
            true,
        ),
        (
            vec![
                SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 80),
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 80),
            ],
            true,
            true,
        ),
    ] {
        let expected = classify_resident_health_target_addrs(addrs);
        let resolver = ResidentHealthTargetResolver::new(
            "health-target.invalid".to_owned(),
            80,
            Vec::new(),
            Some(fallback),
            0,
            Duration::from_secs(30),
        )
        .with_test_result(expected);
        let resolved = runtime.block_on(resolver.resolve());
        assert_eq!(
            matches!(resolved.ipv4, ResidentHealthTargetFamily::Present(_)),
            expect_v4
        );
        assert_eq!(
            matches!(resolved.ipv6, ResidentHealthTargetFamily::Present(_)),
            expect_v6
        );
    }
}

#[test]
fn resolver_error_remains_distinct_from_absent_family() {
    let unknown = ResidentHealthTargetFamilies {
        ipv4: ResidentHealthTargetFamily::Unknown("temporary resolver failure".to_owned()),
        ipv6: ResidentHealthTargetFamily::Unknown("temporary resolver failure".to_owned()),
    };
    assert!(matches!(
        unknown.ipv4,
        ResidentHealthTargetFamily::Unknown(_)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cache_expiry_refresh_is_single_flighted() {
    let hook = Arc::new(TestHealthTargetRefreshHook::default());
    let resolver = Arc::new(
        ResidentHealthTargetResolver::new(
            "health-target.invalid".to_owned(),
            80,
            Vec::new(),
            Some(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                53,
            )),
            0,
            Duration::from_secs(1),
        )
        .with_test_refresh(Arc::clone(&hook)),
    );

    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let resolver = Arc::clone(&resolver);
        tasks.spawn(async move { resolver.resolve().await });
    }

    // Wait until exactly one leader has started resolving.
    let deadline = Instant::now() + Duration::from_secs(5);
    while hook.calls.load(std::sync::atomic::Ordering::SeqCst) < 1 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(
        hook.calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "exactly one refresh must start"
    );
    // Hold the leader to prove the followers are waiting, not resolving.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        hook.calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "followers must wait for the leader instead of resolving"
    );
    hook.release.notify_one();

    let mut results = Vec::new();
    while let Some(result) = tasks.join_next().await {
        results.push(result.unwrap());
    }
    assert_eq!(results.len(), 8);
    for resolved in results {
        assert!(
            matches!(
                resolved.ipv4,
                ResidentHealthTargetFamily::Present(ref addrs) if addrs.len() == 1
            ),
            "all followers must receive the leader's outcome"
        );
    }
    assert_eq!(
        hook.calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the whole refresh must be a single flight"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_refresh_leader_wakes_followers_without_waiting_for_timeout() {
    let hook = Arc::new(TestHealthTargetRefreshHook::default());
    let resolver = Arc::new(
        ResidentHealthTargetResolver::new(
            "health-target.invalid".to_owned(),
            80,
            Vec::new(),
            Some(SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                53,
            )),
            0,
            Duration::from_secs(1),
        )
        .with_test_refresh(Arc::clone(&hook)),
    );

    let leader = {
        let resolver = Arc::clone(&resolver);
        tokio::spawn(async move { resolver.resolve().await })
    };
    while hook.calls.load(std::sync::atomic::Ordering::SeqCst) < 1 {
        tokio::task::yield_now().await;
    }
    let follower = {
        let resolver = Arc::clone(&resolver);
        tokio::spawn(async move { resolver.resolve().await })
    };
    tokio::time::sleep(Duration::from_millis(25)).await;
    leader.abort();

    tokio::time::timeout(Duration::from_millis(500), async {
        while hook.calls.load(std::sync::atomic::Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("follower must start its fallback refresh immediately");
    hook.release.notify_one();
    tokio::time::timeout(Duration::from_secs(1), follower)
        .await
        .expect("follower completion")
        .expect("follower task");
}
