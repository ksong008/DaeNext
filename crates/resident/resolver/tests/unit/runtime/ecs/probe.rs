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
    assert!((8500..=10000).contains(&(e.refresh - (now + interval)).as_millis()));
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
                &Events::default(),
                &policies::Slot::test_auto(),
                Instant::now()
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
        "enabled: 'true'\ndefault: 'direct'\ndirect_probe: 'https://8.8.8.8/ip'",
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
    assert_eq!(plan.cache.snapshot_for_reload().unwrap().entry_count(), 1);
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
    assert!((8500..=10000).contains(&(obs.refresh - now).as_millis()));
    assert_eq!(obs.cancellations, 0);
    obs.finish(
        now,
        Duration::from_secs(600),
        observed_prefix(b"9.9.9.9", false, 24),
    );
    assert_eq!(obs.failures, 0);
}

#[test]
fn failure_delay_is_jittered_after_applying_both_caps() {
    let now = Instant::now();
    for interval in [60u64, 600] {
        let mut o = Observation::empty(now);
        let mut delays = std::collections::BTreeSet::new();
        fastrand::seed(2345);
        for attempt in 0..24 {
            o.finish(now, Duration::from_secs(interval), None);
            let limit = interval.min(10 << attempt.min(5));
            let ms = o.refresh.duration_since(now).as_millis();
            assert!((u128::from(limit) * 850..=u128::from(limit) * 1000).contains(&ms));
            if attempt >= 5 {
                delays.insert(ms);
            }
        }
        assert!(delays.len() > 1);
    }
}
#[tokio::test]
async fn observed_prefix_respects_client_limit_on_wire_and_in_partition() {
    use tokio::net::TcpListener;
    for bits in [0, 16, 24] {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let mut cfg = crate::runtime::ecs::tests::configured(
            addr,
            "enabled: 'true'\nclient: 'strip'\ndefault: 'direct'\ndirect_probe: 'https://8.8.8.8/ip'",
        );
        cfg.dns.upstream[0] = format!("main:tcp://{addr}");
        let mut plan = ResidentDnsPlan::asis(0);
        plan.ecs = Policy::compile(&cfg).unwrap();
        let r = &plan.ecs.as_ref().unwrap().probes;
        let mut obs = Observation::empty(Instant::now());
        obs.finish(
            Instant::now(),
            r.interval,
            observed_prefix(b"8.8.4.37", false, 24),
        );
        let path = Path::new(&Target {
            target: addr,
            selection: Direct { mark: plan.mark },
        });
        r.observations.lock().unwrap().entries.insert(path, obs);
        for sem in &r.slots {
            sem.clone().try_acquire_many_owned(4).unwrap().forget();
        }
        let upstreams = parse_dns_upstreams(&cfg, r.interval).unwrap();
        plan.request_default_action =
            parse_request_default_action(&cfg.dns.routing.request.fallback, &upstreams.by_tag)
                .unwrap();
        let raw = build_dns_query_packet(71, "privacy.example", 1).unwrap();
        let question = crate::edns::ecs_query(
            &DnsPacketView::parse(&raw).unwrap(),
            &IpPrefix::new("1.1.1.0".parse().unwrap(), bits).unwrap(),
        )
        .unwrap();
        let upstream = async {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut wire = vec![0; stream.read_u16().await.unwrap() as usize];
            stream.read_exact(&mut wire).await.unwrap();
            match bits {
                0 => assert_eq!(&wire[2..], &question[2..]),
                16 => assert!(wire.ends_with(&[0, 8, 0, 6, 0, 1, 16, 0, 8, 8])),
                _ => assert!(wire.ends_with(&[0, 8, 0, 7, 0, 1, 24, 0, 8, 8, 4])),
            }
            let reply = crate::runtime::tests::a_response_for_query(&wire, [192, 0, 2, 7]);
            stream.write_u16(reply.len() as u16).await.unwrap();
            stream.write_all(&reply).await.unwrap();
        };
        let (reply, ()) = time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                handle_resident_dns_udp_async(&plan, addr, &question),
                upstream
            )
        })
        .await
        .unwrap();
        let answer = reply.unwrap();
        assert_eq!(answer[3] & 15, 0);
        assert_eq!(DnsPacketView::parse(&answer).unwrap().answer_count(), 1);
        assert!(answer.windows(4).any(|v| v == [192, 0, 2, 7]));
        if bits > 0 {
            let p = observed_prefix(b"8.8.4.37", false, bits);
            assert_eq!(tags::decode(tags::encode(p).unwrap()), p);
        }
        assert_eq!(plan.cache.entry_count().unwrap(), 0);
    }
}

#[test]
fn policy_subscriptions_share_observations_and_isolate_late_completion() {
    let addr: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let cfg = crate::runtime::ecs::tests::configured(
        addr,
        "enabled: 'true'\ndefault: 'auto'\ndirect_probe: 'https://8.8.8.8/ip'",
    );
    let r = Registry::new(&cfg, &Settings::parse(&cfg.dns).unwrap()).unwrap();
    let f = Arc::new(ResidentDnsForwarderCache::default());
    let target = |mark| Target {
        target: addr,
        selection: Direct { mark },
    };
    let a = target(1);
    let b = target(2);
    let now = Instant::now();
    let one = observed_prefix(b"8.8.4.4", false, 24);
    let two = observed_prefix(b"1.1.1.1", false, 24);
    let mut table = r.observations.lock().unwrap();
    for (target, p) in [(&a, one), (&b, two)] {
        let mut e = Observation::empty(now);
        e.finish(now, r.interval, p);
        table.entries.insert(Path::new(target), e);
    }
    drop(table);
    let first = policies::Slot::test_auto();
    let mut second = policies::Slot::test_auto();
    second.id = 1;
    let lookup = |target: &Target, slot: &policies::Slot| {
        r.lookup(
            target,
            &f,
            r.direct.as_ref().unwrap(),
            r.next_sequence(),
            &Events::default(),
            slot,
            Instant::now(),
        )
    };
    assert_eq!(lookup(&a, &first), one);
    assert_eq!(lookup(&a, &second), one);
    assert_eq!(lookup(&b, &first), two);
    {
        let mut table = r.observations.lock().unwrap();
        let old = table.entries.get_mut(&Path::new(&a)).unwrap();
        assert_eq!(old.users.len(), 1);
        old.publish();
        assert_eq!(first.snapshots[0].read(&b, now), Some(two));
        assert_eq!(second.snapshots[0].read(&a, now), Some(one));
        assert_eq!(first.snapshots[0].read(&b, now + r.interval), None);
        assert_eq!(first.snapshots[1].read(&a, now), None);
    }
    assert_eq!(lookup(&a, &first), one);
    let mut table = r.observations.lock().unwrap();
    assert_eq!(table.entries[&Path::new(&a)].users.len(), 2);
    assert!(table.entries[&Path::new(&b)].idle_since.is_some());
    table.reap(Instant::now() + RETAIN + Duration::from_secs(1));
    assert!(!table.entries.contains_key(&Path::new(&b)));
    assert_eq!(table.entries.len(), 1);
}

#[test]
fn atomic_read_never_pairs_an_old_binding_with_a_new_tag() {
    let snapshot = Snapshot::default();
    let target = |mark| Target {
        target: "127.0.0.1:53".parse().unwrap(),
        selection: Direct { mark },
    };
    let targets = [target(10), target(11)];
    let prefixes = [
        observed_prefix(b"8.8.4.4", false, 24),
        observed_prefix(b"1.1.1.1", false, 24),
    ];
    let now = Instant::now();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for i in 0..10000 {
                snapshot.publish(&targets[i % 2].selection, prefixes[i % 2], now + LIMIT);
            }
        });
        for _ in 0..4 {
            scope.spawn(|| {
                for i in 0..10000 {
                    if let Some(p) = snapshot.read(&targets[i % 2], now) {
                        assert_eq!(p, prefixes[i % 2]);
                    }
                }
            });
        }
    });
    assert_eq!(snapshot.read(&targets[1], now + LIMIT), None);
}

#[tokio::test]
async fn public_auto_uses_one_observation_across_protocols_and_freezes_tc_retry() {
    let addr: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let mut cfg = crate::runtime::ecs::tests::configured(
        addr,
        "enabled: 'true'\ndefault: 'auto'\ndirect_probe: 'https://8.8.8.8/ip'",
    );
    let mut plan = ResidentDnsPlan::asis(0);
    plan.ecs = Policy::compile(&cfg).unwrap();
    let policy = plan.ecs.as_ref().unwrap();
    let r = &policy.probes;
    let _guard = r.slots[0].clone().try_acquire_many_owned(4).unwrap();
    let t = Target {
        target: addr,
        selection: Direct { mark: plan.mark },
    };
    let prefix = observed_prefix(b"8.8.4.37", false, 24);
    let mut e = Observation::empty(Instant::now());
    e.finish(Instant::now(), r.interval, prefix);
    r.observations
        .lock()
        .unwrap()
        .entries
        .insert(Path::new(&t), e);
    let wire = build_dns_query_packet(313, "auto.example", 1).unwrap();
    let request = DnsPacketView::parse(&wire).unwrap();
    for scheme in ["tcp", "udp", "tls", "https", "quic", "h3", "tcp+udp"] {
        cfg.dns.upstream[0] = format!("main:{scheme}://{addr}");
        let upstreams = parse_dns_upstreams(&cfg, r.interval).unwrap();
        let action =
            parse_request_default_action(&cfg.dns.routing.request.fallback, &upstreams.by_tag)
                .unwrap();
        let ResidentDnsRequestAction::Upstream(u) = &action else {
            panic!()
        };
        let base = DnsCacheKey::new("auto.example", 1, 1);
        let mut key = response_cache::scoped_key(base, &request, &action, addr);
        let session = policy
            .prepare(&plan, &action, Instant::now(), &mut key, None, 0)
            .unwrap();
        assert_eq!(tags::decode(key.base.ecs_tag), prefix, "{scheme}");
        for local in ["127.0.0.1:53", "192.168.1.1:53", "[::1]:53"] {
            let local = Target {
                target: local.parse().unwrap(),
                selection: t.selection.clone(),
            };
            assert_eq!(session.prefix(u, &local), None);
        }
        ACTIVE
            .scope(
                session,
                attempt::FROZEN.scope(Default::default(), async {
                    let first = outgoing(u, &t, &wire).unwrap();
                    let bytes = first.payload();
                    assert!(
                        bytes
                            .windows(11)
                            .any(|b| b == [0, 8, 0, 7, 0, 1, 24, 0, 8, 8, 4])
                    );
                    assert_eq!(
                        bytes.len() == 128,
                        matches!(scheme, "tls" | "https" | "quic" | "h3")
                    );
                    if scheme == "tcp+udp" {
                        let mut entries = r.observations.lock().unwrap();
                        let e = entries.entries.get_mut(&Path::new(&t)).unwrap();
                        e.finish(Instant::now(), r.interval, None);
                        e.publish();
                        drop(entries);
                        assert_eq!(outgoing(u, &t, &wire).unwrap().payload(), bytes);
                        let changed = Target {
                            target: addr,
                            selection: Direct {
                                mark: plan.mark + 1,
                            },
                        };
                        let fallback = outgoing(u, &changed, &wire).unwrap();
                        assert_eq!(fallback.payload(), wire);
                        assert!(publishable());
                        fallback.finish(Ok(wire.clone())).unwrap();
                        assert!(!cacheable() && !publishable());
                    }
                }),
            )
            .await;
    }
    assert_eq!(r.observations.lock().unwrap().entries.len(), 1);
}

#[tokio::test]
async fn dual_stack_auto_partitions_by_route_preference_without_probing() {
    let addr: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let other: SocketAddr = "[2606:4700:4700::1111]:53".parse().unwrap();
    let mut cfg = crate::runtime::ecs::tests::configured(
        addr,
        "enabled: 'true'\ndefault: 'auto'\ndirect_probe: 'https://8.8.8.8/ip'",
    );
    cfg.dns.bootstrap = Some(addr);
    cfg.dns.ecs.retain(|v| !v.starts_with("direct_probe"));
    cfg.dns
        .ecs
        .push("direct_probe:https://echo.example/ip".into());
    let mut plan = ResidentDnsPlan::asis(0);
    let policy = Policy::compile(&cfg).unwrap().unwrap();
    let r = &policy.probes;
    let p4 = observed_prefix(b"8.8.4.37", false, 24);
    let p6 = observed_prefix(b"2606:4700:1234:5600::1", true, 56);
    for (target, prefix) in [(addr, p4), (other, p6)] {
        let t = Target {
            target,
            selection: Direct { mark: plan.mark },
        };
        let mut obs = Observation::empty(Instant::now());
        obs.finish(Instant::now(), r.interval, prefix);
        r.observations
            .lock()
            .unwrap()
            .entries
            .insert(Path::new(&t), obs);
    }
    let us = parse_dns_upstreams(&cfg, r.interval).unwrap();
    let mut action =
        parse_request_default_action(&cfg.dns.routing.request.fallback, &us.by_tag).unwrap();
    let ResidentDnsRequestAction::Upstream(u) = &mut action else {
        unreachable!()
    };
    u.target.host = "dual.example".into();
    u.target.literal_addr = None;
    u.target
        .resolved_addrs
        .complete_background_refresh(Ok(ResolvedHostAddrs {
            addrs: vec![addr, other],
            valid_for: r.interval,
        }));
    let wire = build_dns_query_packet(1, "auto.example", 1).unwrap();
    let req = DnsPacketView::parse(&wire).unwrap();
    for (family, prefix) in [(DNS_QTYPE_A, p4), (DNS_QTYPE_AAAA, p6), (DNS_QTYPE_A, p4)] {
        plan.ipversion_prefer = Some(family);
        let mut key =
            response_cache::scoped_key(DnsCacheKey::new("auto.example", 1, 1), &req, &action, addr);
        let session = policy
            .prepare(&plan, &action, Instant::now(), &mut key, None, 0)
            .unwrap();
        assert!(key.reusable());
        assert_eq!(tags::decode(key.base.ecs_tag), prefix);
        let ResidentDnsRequestAction::Upstream(u) = &action else {
            unreachable!()
        };
        assert_eq!(
            session.pins[&u.index].targets[0].target.is_ipv6(),
            family == DNS_QTYPE_AAAA
        );
    }
}
