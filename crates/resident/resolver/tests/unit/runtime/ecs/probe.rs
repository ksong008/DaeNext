use super::*;

#[test]
fn mask_before_comparing_and_fail_closed() {
    let a = observed_prefix(b"8.8.8.123\n", false, 24);
    assert!(a.is_some());
    assert_eq!(a, observed_prefix(b"8.8.8.9", false, 24));
    assert_ne!(a, observed_prefix(b"8.8.4.4", false, 24));
    assert!(observed_prefix(b"2606:4700:1234:56ff::1", true, 56).is_some());
    for body in [
        "::1",
        "10.0.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "2606:4700::1",
        "8.8.8.8, 1.1.1.1",
        "{}",
    ] {
        assert!(observed_prefix(body.as_bytes(), false, 24).is_none());
    }
    let now = Instant::now();
    let mut e = Observation::empty(now);
    let interval = Duration::from_secs(60);
    e.finish(now, interval, a);
    assert_eq!(e.refresh, now + interval);
    e.finish(now + interval, interval, None);
    assert!(e.prefix.is_none());
    assert_eq!(e.refresh, now + interval + Duration::from_secs(10));
}

#[tokio::test]
async fn echo_requires_success_and_supports_chunked() {
    for (status, success) in [(200, true), (301, false), (500, false)] {
        let response = format!(
            "HTTP/1.1 {status} test\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n8.8.8.8\r\n0\r\n\r\n"
        );
        let r = transport::wire::echo_body(&mut response.as_bytes()).await;
        assert_eq!(r.is_ok(), success);
        if let Ok(body) = r {
            assert_eq!(body, b"8.8.8.8")
        }
    }
}

#[tokio::test]
async fn on_demand_paths_coalesce_before_io_and_separate_families() {
    let cfg = crate::runtime::ecs::tests::configured(
        "127.0.0.1:53".parse().unwrap(),
        "enabled: 'true'\ndefault: 'auto'\ndirect_probe: 'https://8.8.8.8:8443/ip'",
    );
    let registry = Registry::new(&cfg, &Settings::parse(&cfg.dns).unwrap()).unwrap();
    assert!(registry.proxy.is_none());
    assert_eq!(registry.direct.as_ref().unwrap().target.port, 8443);
    let f = Arc::new(ResidentDnsForwarderCache::default());
    let target = |address: &str, mark| Target {
        target: address.parse().unwrap(),
        selection: Direct { mark },
    };
    let a = target("127.0.0.1:53", 10);
    let b = target("127.0.0.2:853", 10);
    assert_eq!(Path::new(&a), Path::new(&b));
    assert_ne!(Path::new(&a), Path::new(&target("[::1]:53", 10)));
    assert_ne!(Path::new(&a), Path::new(&target("127.0.0.1:53", 11)));
    // Current-thread runtime, no yield until the owner is closed. No network I/O.
    for t in [&a, &b] {
        assert_eq!(
            registry.lookup(
                t,
                &f,
                registry.direct.as_ref().unwrap(),
                registry.next_sequence(),
                &Events::default()
            ),
            None
        )
    }
    assert_eq!(registry.observations.lock().unwrap().entries.len(), 1);
    assert_eq!(registry.slots[0].available_permits(), 3);
    assert_eq!(registry.slots[1].available_permits(), 4);
    f.closing.store(true, Ordering::Release);
    tokio::task::yield_now().await;
    assert_eq!(registry.slots[0].available_permits(), 4);
}

#[tokio::test]
async fn tcp_uses_observed_prefix_for_selected_mark_without_external_probes() {
    use tokio::net::TcpListener;
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let mut cfg = crate::runtime::ecs::tests::configured(
        addr,
        "enabled: 'true'\ndefault: 'auto'\ndirect_probe: 'https://8.8.8.8/ip'",
    );
    cfg.dns.upstream[0] = format!("main:tcp://{addr}");
    let mut plan = ResidentDnsPlan::asis(0);
    plan.ecs = Policy::compile(&cfg).unwrap();
    let r = &plan.ecs.as_ref().unwrap().probes;
    let mut observation = Observation::empty(Instant::now());
    observation.finish(
        Instant::now(),
        r.interval,
        observed_prefix(b"8.8.4.37", false, 24),
    );
    let path = Path::new(&Target {
        target: addr,
        selection: Direct { mark: plan.mark },
    });
    r.observations
        .lock()
        .unwrap()
        .entries
        .insert(path, observation);
    // Exhaust permits so a test regression can never reach a real echo service.
    let _guard = r.slots[0].clone().try_acquire_many_owned(4).unwrap();
    let upstreams = parse_dns_upstreams(&cfg, r.interval).unwrap();
    plan.request_default_action =
        parse_request_default_action(&cfg.dns.routing.request.fallback, &upstreams.by_tag).unwrap();
    let question = build_dns_query_packet(80, "auto.example", 1).unwrap();
    let mock = async {
        let (mut peer, _) = server.accept().await.unwrap();
        let mut wire = vec![0; peer.read_u16().await.unwrap() as usize];
        peer.read_exact(&mut wire).await.unwrap();
        assert!(wire.ends_with(&[0, 8, 0, 7, 0, 1, 24, 0, 8, 8, 4]));
        let reply = crate::runtime::tests::a_response_for_query(&wire, [192, 0, 2, 7]);
        peer.write_u16(reply.len() as u16).await.unwrap();
        peer.write_all(&reply).await.unwrap();
    };
    let (response, ()) = time::timeout(Duration::from_secs(2), async {
        tokio::join!(handle_resident_dns_udp_async(&plan, addr, &question), mock)
    })
    .await
    .unwrap();
    assert!(response.unwrap().ends_with(&[192, 0, 2, 7]));
    assert_eq!(plan.cache.entry_count().unwrap(), 1);
    assert_eq!(plan.cache.snapshot_for_reload().unwrap().entry_count(), 0);
}

#[tokio::test]
async fn only_last_consumer_cancels_and_an_older_request_cannot_reclaim_the_path() {
    let addr = "127.0.0.1:443".parse().unwrap();
    let old = Path {
        chain: Some(vec!["a".into()]),
        mark: 1,
        v6: false,
    };
    let new = Path {
        chain: Some(vec!["b".into()]),
        mark: 1,
        v6: false,
    };
    let mut state = State::default();
    let mut probe = Observation::empty(Instant::now());
    let (tx, rx) = watch::channel(None);
    probe.activity = Some(tx);
    let mut task = tokio::spawn(abandoned(rx));
    probe.task = Some(task.abort_handle());
    for u in [1, 2] {
        assert!(state.select((u, addr), 1, &old));
        probe.users.insert((u, addr), 1);
    }
    state.entries.insert(old.clone(), probe);
    assert!(state.select((1, addr), 2, &new));
    assert!(
        time::timeout(IDLE_GRACE + Duration::from_millis(10), &mut task)
            .await
            .is_err()
    );
    assert!(!state.select((1, addr), 1, &old));
    assert!(state.select((2, addr), 3, &new));
    assert!(
        time::timeout(Duration::from_millis(15), &mut task)
            .await
            .is_err()
    );
    assert!(state.select((1, addr), 4, &old));
    state.entries.get_mut(&old).unwrap().attach((1, addr), 4);
    assert!(
        time::timeout(IDLE_GRACE + Duration::from_millis(10), &mut task)
            .await
            .is_err()
    );
    assert!(state.select((1, addr), 5, &new));
    time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn shutdown_bypasses_idle_grace() {
    let path = Path {
        chain: None,
        mark: 0,
        v6: false,
    };
    let mut state = State::default();
    let mut probe = Observation::empty(Instant::now());
    let task = tokio::spawn(std::future::pending::<()>());
    probe.task = Some(task.abort_handle());
    state.entries.insert(path, probe);
    state.cancel();
    let result = time::timeout(IDLE_GRACE, task).await.unwrap();
    assert!(result.unwrap_err().is_cancelled());
}

#[test]
fn repeated_switches_back_off_independently_of_failures() {
    let now = Instant::now();
    let mut obs = Observation::empty(now);
    for expected in [250, 500, 1000, 2000, 4000, 8000, 8000] {
        obs.cancelled(now);
        assert_eq!(obs.refresh - now, Duration::from_millis(expected));
        assert_eq!(obs.failures, 0);
    }
    obs.finish(now, Duration::from_secs(600), None);
    assert_eq!(obs.refresh - now, Duration::from_secs(10));
    assert_eq!(obs.cancellations, 0);
    obs.finish(
        now,
        Duration::from_secs(600),
        observed_prefix(b"9.9.9.9", false, 24),
    );
    assert_eq!(obs.failures, 0);
}
