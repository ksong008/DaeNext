use super::*;
use std::time::Duration;
use tokio::net::UdpSocket;

fn group(mode: &str, tags: &str, addresses: &[SocketAddr; 3]) -> ResidentDnsRequestAction {
    let text = format!(
        "global {{}}\nrouting {{}}\ndns {{\nupstream {{\none: 'udp://{}'\ntwo: 'udp://{}'\nthree: 'udp://{}'\n}}\nrouting {{\nrequest {{\nfallback: {mode}({tags})\n}}\n}}\n}}",
        addresses[0], addresses[1], addresses[2]
    );
    let sections = dae_config::parser::parse_config(&text).unwrap();
    let config = dae_config::schema::build_config(&sections).unwrap();
    let upstreams = parse_dns_upstreams(&config, Duration::from_secs(30)).unwrap();
    parse_request_default_action(&config.dns.routing.request.fallback, &upstreams.by_tag).unwrap()
}

async fn respond(socket: &UdpSocket, rcode: u8) {
    let mut buf = [0; 512];
    let (n, client) = socket.recv_from(&mut buf).await.unwrap();
    let packet = if rcode == 0 {
        tests::a_response_for_query(&buf[..n], [192, 0, 2, 3])
    } else {
        buf[2] = 0x81;
        buf[3] = 0x80 | rcode;
        buf[..n].to_vec()
    };
    socket.send_to(&packet, client).await.unwrap();
}

#[tokio::test]
async fn parallel_skips_errors_and_shares_only_the_third_upstreams_accepted_answer() {
    let mut servers = Vec::new();
    for _ in 0..3 {
        servers.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let addresses = std::array::from_fn(|i| servers[i].local_addr().unwrap());
    let mut plan = ResidentDnsPlan::asis(0);
    plan.request_default_action = group("parallel", "one,two,three", &addresses);
    let wire = build_dns_query_packet(0x1234, "www.example", 1).unwrap();
    let request = DnsPacketView::parse(&wire).unwrap();
    let key = |action: &ResidentDnsRequestAction| {
        response_cache::scoped_key(
            dns_cache_key_for_request(&request).unwrap(),
            &request,
            action,
            addresses[0],
        )
    };
    let original = key(&plan.request_default_action);
    assert_ne!(
        original,
        key(&group("parallel", "three,two,one", &addresses))
    );
    assert_ne!(
        original,
        key(&group("staggered", "one,two,three", &addresses))
    );

    let result = time::timeout(Duration::from_secs(3), async {
        let (result, (), (), ()) = tokio::join!(
            handle_resident_dns_local_trace_async(&plan, addresses[0], &wire),
            respond(&servers[0], 2),
            respond(&servers[1], 5),
            respond(&servers[2], 0)
        );
        result.unwrap()
    })
    .await
    .unwrap();
    assert_eq!(result.trace.request_routing, "parallel");
    assert_eq!(result.trace.upstream.as_deref(), Some("three"));
    assert!(result.response.ends_with(&[192, 0, 2, 3]));
    let response = handle_resident_dns_udp_async(&plan, addresses[0], &wire)
        .await
        .unwrap();
    assert!(response.ends_with(&[192, 0, 2, 3]));
    assert_eq!(plan.cache.entry_count().unwrap(), 1);
    let metrics = plan.cache.cache_metrics();
    assert_eq!(metrics["secondaryWins"], 1);
    assert_eq!(metrics["upstreamExchanges"], 3);
}

#[tokio::test]
async fn staggered_does_not_send_a_backup_after_a_fast_nxdomain() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut plan = ResidentDnsPlan::asis(0);
    let addresses = [
        first.local_addr().unwrap(),
        "127.0.0.1:1".parse().unwrap(),
        "127.0.0.1:2".parse().unwrap(),
    ];
    plan.request_default_action = group("staggered", "one,two,three", &addresses);
    let query = build_dns_query_packet(7, "negative.example", 1).unwrap();
    let (answer, ()) = tokio::join!(
        handle_resident_dns_udp_async(&plan, addresses[0], &query),
        respond(&first, 3)
    );
    assert_eq!(answer.unwrap()[3] & 15, 3);
    assert_eq!(plan.cache.cache_metrics()["secondaryStarted"], 0);
}

fn padded_response(query: &[u8], size: usize) -> Vec<u8> {
    let mut wire = tests::a_response_for_query(query, [192, 0, 2, 44]);
    wire[11] = 1;
    let pad = (size - wire.len() - 15) as u16;
    wire.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0]);
    wire.extend_from_slice(&(pad + 4).to_be_bytes());
    wire.extend_from_slice(&12u16.to_be_bytes());
    wire.extend_from_slice(&pad.to_be_bytes());
    wire.resize(size, 0);
    wire
}

#[tokio::test]
async fn oversized_foreground_and_prefetch_keep_distinct_stale_and_reload_semantics() {
    let mut plan = ResidentDnsPlan::asis(0);
    plan.cache = Arc::new(ResidentDnsRuntimeCache::with_stale_retention(60));
    let addr = "127.0.0.1:53".parse().unwrap();
    let payload = build_dns_query_packet(11, "size.example", 1).unwrap();
    let request = DnsPacketView::parse(&payload).unwrap();
    let key =
        dns_response_cache_key_for_request_action(&request, &plan.request_default_action, addr)
            .unwrap();
    let small = padded_response(&payload, 4096);
    let large = padded_response(&payload, 4097);
    let context = ProxyDnsRequestContext::from_timeout(Duration::from_secs(2));
    record_accepted_dns_response_async(
        &plan,
        &key,
        &small,
        context,
        None,
        plan.cache.start(&key.base),
    )
    .await
    .unwrap();
    let (_, hit) = request::lookup(&plan, &key, &request, context)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(hit.entry.packed_response.len(), 4096);
    let route_only = response_cache::plan_dns_response_cache(&plan, unix_now(), &large)
        .unwrap()
        .unwrap();
    assert!(route_only.entry.packed_response.is_empty());
    assert_eq!(route_only.entry.ips, hit.entry.ips);
    let refresh = RefreshGuard {
        cache: plan.cache.clone(),
        key: key.clone(),
        entry: hit.entry.clone(),
    };
    assert!(
        record_accepted_dns_response_async(
            &plan,
            &key,
            &large,
            context,
            Some(refresh),
            plan.cache.start(&key.base)
        )
        .await
        .is_err()
    );
    assert!(plan.cache.is_current(&key, &hit.entry));
    record_accepted_dns_response_async(
        &plan,
        &key,
        &large,
        context,
        None,
        plan.cache.start(&key.base),
    )
    .await
    .unwrap();
    assert_eq!(plan.cache.cache_metrics()["oversizedSkipped"], 2);
    assert_eq!(plan.cache.entry_count().unwrap(), 0);
    let snapshot = plan.cache.snapshot_for_reload().unwrap();
    assert_eq!(
        ResidentDnsRuntimeCache::default()
            .restore_reload_snapshot(&snapshot)
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn explicit_failure_advances_without_waiting_for_the_first_gap() {
    let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addresses = [
        a.local_addr().unwrap(),
        b.local_addr().unwrap(),
        "127.0.0.1:1".parse().unwrap(),
    ];
    let mut plan = ResidentDnsPlan::asis(0);
    plan.request_default_action = group("staggered", "one,two,three", &addresses);
    let query = build_dns_query_packet(22, "immediate.example", 1).unwrap();
    let (answer, (), ()) = time::timeout(Duration::from_millis(240), async {
        tokio::join!(
            handle_resident_dns_udp_async(&plan, addresses[0], &query),
            respond(&a, 2),
            respond(&b, 0)
        )
    })
    .await
    .unwrap();
    assert!(answer.unwrap().ends_with(&[192, 0, 2, 3]));
}

#[tokio::test]
async fn servfail_is_suppressed_and_nonrecursive_misses_do_not_send() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let mut plan = ResidentDnsPlan::asis(0);
    let ResidentDnsRequestAction::Group(g) = group(
        "parallel",
        "one,two",
        &[addr, "127.0.0.1:3".parse().unwrap(), addr],
    ) else {
        unreachable!()
    };
    plan.request_default_action = ResidentDnsRequestAction::Upstream(g.members[0].clone());
    let mut wire = build_dns_query_packet(17, "failure.test", 1).unwrap();
    wire[2] = 0;
    let r = handle_resident_dns_udp_async(&plan, addr, &wire)
        .await
        .unwrap();
    assert_eq!(r[3] & 15, 5);
    assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], 0);
    wire[2] = 1;
    let (first, _) = tokio::join!(
        handle_resident_dns_udp_async(&plan, addr, &wire),
        respond(&socket, 2)
    );
    assert_eq!(first.unwrap()[3] & 15, 2);
    wire[1] = 55;
    let second = handle_resident_dns_udp_async(&plan, addr, &wire)
        .await
        .unwrap();
    assert_eq!(second[1], 55);
    assert_eq!(second[3] & 15, 2);
    assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], 1);
    time::sleep(Duration::from_millis(2050)).await;
    let (recovered, _) = tokio::join!(
        handle_resident_dns_udp_async(&plan, addr, &wire),
        respond(&socket, 0)
    );
    assert!(recovered.unwrap().ends_with(&[192, 0, 2, 3]));
    wire[2] = 0;
    wire[1] = 91;
    let cached = handle_resident_dns_udp_async(&plan, addr, &wire)
        .await
        .unwrap();
    assert!(cached.ends_with(&[192, 0, 2, 3]));
    assert_eq!(cached[1], 91);
    assert_eq!(cached[2] & 1, 0);
    wire[3] |= 0x10;
    let different = handle_resident_dns_udp_async(&plan, addr, &wire)
        .await
        .unwrap();
    assert_eq!(different[3] & 15, 5);
    assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], 2);
}

#[tokio::test]
async fn wide_allowance_reserves_late_candidates_and_tcp_fallback() {
    let addr = "127.0.0.1:53".parse().unwrap();
    let ResidentDnsRequestAction::Group(g) = group(
        "parallel",
        "one,two",
        &[addr, "127.0.0.1:3".parse().unwrap(), addr],
    ) else {
        unreachable!()
    };
    let mut g = (*g).clone();
    g.members = (0..17)
        .map(|index| ResidentDnsUpstream {
            index,
            ..g.members[0].clone()
        })
        .collect();
    exchanges::scope(&ResidentDnsRequestAction::Group(Arc::new(g)), async {
        assert!(exchanges::charge(None, false).is_ok());
        assert!(exchanges::charge(None, false).is_err());
        for id in 0..17 {
            assert!(exchanges::charge(Some(id), false).is_ok());
        }
        assert!(exchanges::charge(Some(16), true).is_ok());
        assert!(exchanges::charge(Some(16), true).is_err());
    })
    .await;
}

#[test]
fn edns_capacity_is_upstream_local_and_does_not_mutate_client_question() {
    let mut query = build_dns_query_packet(9, "sizing.test", 1).unwrap();
    query[11] = 1;
    query.extend([0, 0, 41, 2, 0, 0, 0, 128, 0, 0, 4, 0, 12, 0, 0]);
    let request = DnsPacketView::parse(&query).unwrap();
    let wire = crate::edns::upstream_query(&request, true)
        .unwrap()
        .unwrap();
    assert_eq!(
        &wire[wire.len() - 11..],
        &[0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]
    );
    assert_eq!(
        crate::edns::Edns::limit(crate::edns::inspect(&request).unwrap()),
        512
    );
}

#[test]
fn named_resolvers_expand_matching_groups_and_refuse_cycles() {
    let mut config = dae_config::schema::build_config(
        &dae_config::parser::parse_config("global {}\nrouting {}\n").unwrap(),
    )
    .unwrap();
    config.dns.upstream = vec![
        "a:udp://127.0.0.1".into(),
        "b:udp://127.0.0.2".into(),
        "c:udp://127.0.0.3".into(),
    ];
    config.dns.resolver = vec!["pair:ordered(a,b)".into(), "all:ordered(pair,c)".into()];
    let named = named::Resolvers::new(&config).unwrap();
    let action = named
        .resolve(&named::Resolvers::parse("all").unwrap())
        .unwrap();
    assert_eq!(action.params.len(), 3);
    config.dns.resolver = vec!["pair:all".into(), "all:pair".into()];
    assert!(named::Resolvers::new(&config).is_err());
}

#[tokio::test]
async fn ordered_prefers_a_valid_primary_but_never_waits_for_a_blackhole() {
    for silent in [false, true] {
        let primary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = primary.local_addr().unwrap();
        let b = backup.local_addr().unwrap();
        let mut plan = ResidentDnsPlan::asis(0);
        plan.request_default_action = group("ordered", "one,two", &[a, b, a]);
        let wire = build_dns_query_packet(1, "wait.test", 1).unwrap();
        let reply = async {
            if !silent {
                time::sleep(Duration::from_millis(30)).await;
                respond(&primary, 3).await
            }
        };
        let (result, _, _) = time::timeout(Duration::from_millis(700), async {
            tokio::join!(
                handle_resident_dns_udp_async(&plan, a, &wire),
                reply,
                respond(&backup, 0)
            )
        })
        .await
        .unwrap();
        assert_eq!(result.unwrap()[3] & 15, if silent { 0 } else { 3 });
    }
}

#[tokio::test]
async fn view_policy_isolates_local_empty_hosts_and_default_cache() {
    let text = "global {}\nrouting {}\ndns {\n hosts {\n example.test: '192.0.2.22'\n }\n views {\n a: 'bind 192.0.2.0/24 example.test A ip=192.0.2.42'\n b: 'bind 192.0.2.0/24 example.test AAAA empty'\n }\n}";
    let config =
        dae_config::schema::build_config(&dae_config::parser::parse_config(text).unwrap()).unwrap();
    let named = named::Resolvers::new(&config).unwrap();
    let upstreams = parse_dns_upstreams(&config, Duration::from_secs(60)).unwrap();
    let mut plan = ResidentDnsPlan::asis(0);
    plan.views = Arc::new(views::Views::compile(&config, &named, &upstreams).unwrap());
    let local = "127.0.0.1:53".parse().unwrap();
    for (client, last) in [
        ("192.0.2.1:9", 42),
        ("203.0.113.1:9", 22),
        ("192.0.2.2:9", 42),
    ] {
        let wire = build_dns_query_packet(1, "example.test", 1).unwrap();
        let (reply, trace, _) = plan
            .local_udp(local, client.parse().unwrap(), &wire, false)
            .await
            .unwrap();
        assert!(trace.is_none());
        assert!(reply.ends_with(&[192, 0, 2, last]));
    }
    let q = build_dns_query_packet(2, "example.test", 28).unwrap();
    let empty = plan
        .local_tcp(local, "192.0.2.1:9".parse().unwrap(), &q)
        .await
        .unwrap()
        .response;
    assert_eq!(empty[2] & 4, 0);
    assert_eq!(empty[3] & 0x2f, 0);
    assert_eq!(empty[6..12], [0; 6]);
    assert_eq!(plan.cache.entry_count().unwrap(), 2);
    assert_eq!(plan.cache.snapshot_for_reload().unwrap().entry_count(), 0);
    assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], 0);
}

#[test]
fn fixed_ecs_rejects_a_mismatched_reply_and_never_exposes_the_subnet() {
    let query = build_dns_query_packet(9, "ecs.test", 1).unwrap();
    let request = DnsPacketView::parse(&query).unwrap();
    let prefix = IpPrefix::parse("192.0.2.192/26").unwrap();
    let mut wire = crate::edns::ecs_query(&request, &prefix).unwrap();
    assert!(wire.ends_with(&[0, 1, 26, 0, 192, 0, 2, 192]));
    wire[2] |= 128;
    let mut invalid = wire.clone();
    *invalid.last_mut().unwrap() = 0;
    assert!(crate::edns::finish_ecs(&request, &mut invalid, &prefix).is_err());
    crate::edns::finish_ecs(&request, &mut wire, &prefix).unwrap();
    assert_eq!(wire.len(), query.len());
    assert_eq!(wire[11], 0);
}

#[tokio::test]
async fn group_redirect_replaces_only_first_attempts_and_keeps_retry_and_tcp_limits() {
    let addresses = [53, 54, 55].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    let initial = group("staggered", "one,two", &addresses);
    let ResidentDnsRequestAction::Group(second) = group("parallel", "one,three", &addresses) else {
        unreachable!()
    };
    let ResidentDnsRequestAction::Group(third) = group("ordered", "two,three", &addresses) else {
        unreachable!()
    };

    exchanges::scope(&initial, async {
        exchanges::charge(Some(0), false).unwrap();
        // Exhaust all but one shared retry before the redirect. The unused
        // first attempt of the staggered sibling must not survive.
        for _ in 0..8 {
            exchanges::retry().unwrap();
        }
        exchanges::enter_group(&second).unwrap();
        exchanges::retry().unwrap();
        assert!(exchanges::retry().is_err());
        assert!(exchanges::charge(Some(1), false).is_err());
        for id in [0, 2] {
            exchanges::charge(Some(id), false).unwrap();
            assert!(exchanges::charge(Some(id), false).is_err());
        }
        exchanges::charge(Some(2), true).unwrap();
        exchanges::enter_group(&third).unwrap();
        for id in [1, 2] {
            exchanges::charge(Some(id), false).unwrap();
        }
        assert!(exchanges::charge(Some(2), true).is_err());
        assert!(exchanges::retry().is_err());
    })
    .await;
}
