use super::*;

fn key(n: usize) -> DnsCacheKey {
    DnsCacheKey {
        view_id: 0,
        ecs_tag: 0,
        qname: format!("n{n}.example."),
        qtype: 1,
        qclass: 1,
    }
}
fn prefix() -> Prefix {
    Prefix("8.8.8.0".parse().unwrap(), 24)
}

#[test]
fn incompatible_requires_distinct_recent_names_and_single_half_open() {
    let r = Registry::default();
    let start = Instant::now();
    let p = prefix();
    for i in [0, 0] {
        assert!(!r.rejected(3, p, &key(i), false, None, start));
    }
    let now = start + PERIOD;
    assert!(!r.rejected(3, p, &key(1), false, None, now));
    assert!(r.rejected(3, p, &key(2), false, None, now));
    assert!(matches!(
        r.check(3, p, &key(3), now + PERIOD - Duration::from_millis(1), true),
        Decision::Plain
    ));
    assert!(matches!(
        r.check(4, p, &key(3), now, true),
        Decision::Normal
    ));
    assert!(matches!(
        r.check(
            3,
            Prefix("2606:4700::".parse().unwrap(), 56),
            &key(3),
            now,
            true
        ),
        Decision::Normal
    ));
    let due = now + PERIOD;
    // Planning a cache hit must not consume the trial.
    assert!(matches!(
        r.check(3, p, &key(4), due, false),
        Decision::Normal
    ));
    let barrier = std::sync::Barrier::new(32);
    let attempts = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..32)
            .map(|i| {
                let reg = &r;
                let b = &barrier;
                scope.spawn(move || {
                    b.wait();
                    reg.check(3, p, &key(i), due, true)
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(
        attempts
            .iter()
            .filter(|d| matches!(d, Decision::Trial(_)))
            .count(),
        1
    );
    assert_eq!(
        attempts
            .iter()
            .filter(|d| matches!(d, Decision::Plain))
            .count(),
        31
    );
    drop(attempts);
    let Decision::Trial(lease) = r.check(3, p, &key(7), due, true) else {
        panic!("cancelled probe stuck")
    };
    assert!(r.rejected(3, p, &key(7), false, Some(&lease), due));
    r.recovered(3, p, &lease);
    assert!(matches!(r.check(3, p, &key(9), due, true), Decision::Plain));
    let Decision::Trial(ok) = r.check(3, p, &key(7), due + PERIOD, true) else {
        panic!("trial missing")
    };
    r.recovered(3, p, &ok);
    assert!(!r.active(3));
}

#[test]
fn refused_lru_is_bounded_and_pins_half_open_trial() {
    let r = Registry::default();
    let now = Instant::now();
    let p = prefix();
    for i in 0..MAX_REFUSED {
        assert!(r.rejected(5, p, &key(i), true, None, now));
    }
    let check = |k: &DnsCacheKey, p| r.check(5, p, k, now, true);
    assert!(matches!(check(&key(0), p), Decision::Plain));
    assert!(r.rejected(5, p, &key(MAX_REFUSED), true, None, now));
    assert!(matches!(check(&key(1), p), Decision::Normal));
    assert!(matches!(check(&key(0), p), Decision::Plain));
    assert!(matches!(
        check(
            &DnsCacheKey {
                qtype: 28,
                ..key(0)
            },
            p
        ),
        Decision::Normal
    ));
    assert!(matches!(
        check(&key(0), Prefix("9.9.9.0".parse().unwrap(), 24)),
        Decision::Normal
    ));
    let Decision::Trial(lease) = r.check(5, p, &key(0), now + PERIOD, true) else {
        panic!("trial missing")
    };
    for i in 100..1100 {
        assert!(r.rejected(5, p, &key(i), true, None, now + PERIOD));
    }
    assert_eq!(
        r.entries.lock().unwrap()[&(5, false)].refused.len(),
        MAX_REFUSED
    );
    assert!(matches!(
        r.check(5, p, &key(0), now + PERIOD, true),
        Decision::Plain
    ));
    r.recovered(5, p, &lease);
    assert!(matches!(
        r.check(5, p, &key(0), now + PERIOD, true),
        Decision::Normal
    ));
}

#[tokio::test]
async fn expired_gate_sends_one_probe_and_recovers_after_valid_response() {
    use crate::runtime::tests::a_response_for_query;
    use tokio::net::UdpSocket;
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let cfg = crate::runtime::ecs::tests::configured(
        addr,
        "enabled: 'true'\ndefault: 'manual 8.8.8.0/24'",
    );
    let mut plan = ResidentDnsPlan::asis(0);
    plan.ecs = Policy::compile(&cfg).unwrap();
    let upstreams = parse_dns_upstreams(&cfg, PERIOD).unwrap();
    plan.request_default_action =
        parse_request_default_action(&cfg.dns.routing.request.fallback, &upstreams.by_tag).unwrap();
    let gate = &plan.ecs.as_ref().unwrap().cooldown;
    let past = Instant::now() - PERIOD;
    assert!(!gate.rejected(0, prefix(), &key(0), false, None, past));
    assert!(gate.rejected(0, prefix(), &key(1), false, None, past));
    let plan = &plan;
    const N: usize = 32;
    let clients = futures_util::future::join_all((0..N).map(|i| async move {
        let pkt = build_dns_query_packet(i as u16, &key(i).qname, 1).unwrap();
        let ans = handle_resident_dns_udp_async(plan, addr, &pkt)
            .await
            .unwrap();
        assert_eq!(ans[3] & 15, 0);
        assert_eq!(&ans[..2], &pkt[..2]);
    }));
    let mock = async {
        let mut buf = [0; 1024];
        let mut probes = 0;
        let mut replies = vec![];
        for _ in 0..N {
            let (n, client) = socket.recv_from(&mut buf).await.unwrap();
            let view = DnsPacketView::parse(&buf[..n]).unwrap();
            probes += usize::from(crate::edns::client_subnet(&view, true).unwrap().is_some());
            replies.push((client, a_response_for_query(&buf[..n], [192, 0, 2, 3])));
        }
        assert_eq!(probes, 1);
        for (client, reply) in replies {
            socket.send_to(&reply, client).await.unwrap();
        }
    };
    time::timeout(Duration::from_secs(3), async {
        tokio::join!(clients, mock)
    })
    .await
    .unwrap();
    assert!(!gate.active(0));
    assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], N);
}
