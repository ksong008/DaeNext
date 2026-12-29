use super::*;
use crate::runtime::tests::a_response_for_query;
use tokio::net::UdpSocket;

pub(super) fn configured(addr: SocketAddr, options: &str) -> Config {
    let text = format!(
        "global {{}}\nrouting {{}}\ndns {{\nupstream {{\nmain: 'udp://{addr}'\n}}\necs {{\n{options}\n}}\nrouting {{\nrequest {{\nfallback: main\n}}\n}}\n}}"
    );
    config::schema::build_config(&config::parser::parse_config(&text).unwrap()).unwrap()
}

fn plan(addr: SocketAddr, mode: &str, client: &str) -> ResidentDnsPlan {
    let cfg = configured(
        addr,
        &format!("enabled: 'true'\nclient: '{client}'\nupstream.main: '{mode}'"),
    );
    let mut plan = ResidentDnsPlan::asis(0);
    let upstreams = parse_dns_upstreams(&cfg, Duration::from_secs(30)).unwrap();
    plan.request_default_action =
        parse_request_default_action(&cfg.dns.routing.request.fallback, &upstreams.by_tag).unwrap();
    plan.ecs = Policy::compile(&cfg).unwrap();
    plan
}

async fn exchange(plan: &ResidentDnsPlan, socket: &UdpSocket, wire: &[u8], octet: u8) -> Vec<u8> {
    let dst = socket.local_addr().unwrap();
    let mock = async {
        let mut buf = [0; 1024];
        let (n, client) = socket.recv_from(&mut buf).await.unwrap();
        let packet = a_response_for_query(&buf[..n], [192, 0, 2, octet]);
        socket.send_to(&packet, client).await.unwrap();
        buf[..n].to_vec()
    };
    let (answer, sent) = time::timeout(Duration::from_secs(2), async {
        tokio::join!(handle_resident_dns_udp_async(plan, dst, wire), mock)
    })
    .await
    .unwrap();
    let answer = answer.unwrap();
    let view = DnsPacketView::parse(&answer).unwrap();
    assert!(crate::edns::client_subnet(&view, true).unwrap().is_none());
    sent
}

#[tokio::test]
async fn masked_cache_partition_survives_a_b_a() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let mut plan = plan(addr, "manual 8.8.8.37/24", "keep");
    let query = build_dns_query_packet(42, "site.example", 1).unwrap();
    let sent = exchange(&plan, &socket, &query, 1).await;
    assert!(sent.ends_with(&[0, 8, 0, 7, 0, 1, 24, 0, 8, 8, 8]));
    let change = |p: &mut ResidentDnsPlan, ip: &str| {
        p.ecs = Policy::compile(&configured(
            addr,
            &format!("enabled: 'true'\nupstream.main: 'manual {ip}/24'"),
        ))
        .unwrap();
    };
    change(&mut plan, "1.1.1.15");
    let sent = exchange(&plan, &socket, &query, 2).await;
    assert!(sent.ends_with(&[24, 0, 1, 1, 1]));
    assert_eq!(plan.cache.entry_count().unwrap(), 2);
    change(&mut plan, "8.8.8.230");
    let old = time::timeout(
        Duration::from_millis(500),
        handle_resident_dns_udp_async(&plan, addr, &query),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(old.ends_with(&[192, 0, 2, 1]));
    assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], 2);
}

#[tokio::test]
async fn downstream_keep_strip_replace_and_off() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let wire = build_dns_query_packet(1, "ecs.example", 1).unwrap();
    let query = crate::edns::ecs_query(
        &DnsPacketView::parse(&wire).unwrap(),
        &IpPrefix::new("8.8.8.0".parse().unwrap(), 24).unwrap(),
    )
    .unwrap();
    for (mode, client, tail) in [
        ("manual 1.1.1.8", "keep", vec![8, 8, 8]),
        ("manual 1.1.1.8", "strip", vec![1, 1, 1]),
        ("off", "strip", vec![]),
        ("off", "keep", vec![8, 8, 8]),
    ] {
        let plan = plan(addr, mode, client);
        let sent = exchange(&plan, &socket, &query, 3).await;
        let view = DnsPacketView::parse(&sent).unwrap();
        assert_eq!(
            crate::edns::client_subnet(&view, true).unwrap().is_some(),
            !tail.is_empty()
        );
        assert!(sent.ends_with(&tail));
        assert_eq!(plan.cache.entry_count().unwrap(), 0);
    }
}

#[test]
fn invalid_duplicate_or_unsafe_ecs_is_rejected() {
    let wire = build_dns_query_packet(1, "ecs.example", 1).unwrap();
    let prefix = IpPrefix::new("8.8.8.0".parse().unwrap(), 23).unwrap();
    let query = crate::edns::ecs_query(&DnsPacketView::parse(&wire).unwrap(), &prefix).unwrap();
    let mut invalid = query.clone();
    *invalid.last_mut().unwrap() |= 1;
    let mut duplicate = query.clone();
    duplicate[wire.len() + 10] = 22;
    duplicate.extend_from_slice(&query[wire.len() + 11..]);
    for bad in [invalid, duplicate] {
        let v = DnsPacketView::parse(&bad).unwrap();
        assert!(crate::edns::client_subnet(&v, false).is_err());
        assert!(crate::edns::client_subnet(&v, true).is_err());
    }
    let mut signed = query;
    signed[11] = 2;
    signed.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]);
    assert!(crate::edns::client_subnet(&DnsPacketView::parse(&signed).unwrap(), true).is_err());
}

#[tokio::test]
async fn rejected_injection_retries_once_and_shares_without_caching_fallback() {
    for (first, second) in [(1, 0), (4, 0), (5, 0), (1, 1), (4, 4), (5, 5)] {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let plan = plan(addr, "manual 8.8.8.0/24", "keep");
        let mock = async {
            let mut buf = [0; 1024];
            for (attempt, rcode) in [first, second].into_iter().enumerate() {
                let (n, client) = socket.recv_from(&mut buf).await.unwrap();
                let packet = DnsPacketView::parse(&buf[..n]).unwrap();
                assert_eq!(
                    crate::edns::client_subnet(&packet, true).unwrap().is_some(),
                    attempt == 0
                );
                let mut response = if rcode == 0 {
                    a_response_for_query(&buf[..n], [192, 0, 2, 9])
                } else {
                    let mut wire = buf[..packet.answer_offset()].to_vec();
                    wire[11] = 0;
                    wire
                };
                response[2] = 0x81;
                response[3] = 0x80 | rcode;
                socket.send_to(&response, client).await.unwrap();
            }
        };
        let one = build_dns_query_packet(11, "reject.example", 1).unwrap();
        let two = build_dns_query_packet(22, "reject.example", 1).unwrap();
        let (a, b, ()) = time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                handle_resident_dns_udp_async(&plan, addr, &one),
                handle_resident_dns_udp_async(&plan, addr, &two),
                mock
            )
        })
        .await
        .unwrap();
        for (r, id) in [(a, 11), (b, 22)] {
            let r = r.unwrap();
            assert_eq!(r[1], id);
            assert_eq!(r[3] & 15, second);
        }
        assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], 2);
        assert_eq!(plan.cache.entry_count().unwrap(), 0);
    }
}

#[test]
fn response_scope_is_bounded_by_family_and_echo_is_still_checked() {
    let q = build_dns_query_packet(12, "scope.example", 1).unwrap();
    let request = DnsPacketView::parse(&q).unwrap();
    for (addr, bits, max) in [("9.9.0.0", 20, 32), ("2606:4700::", 56, 128)] {
        let prefix = IpPrefix::new(addr.parse().unwrap(), bits).unwrap();
        let mut wire = crate::edns::ecs_query(&request, &prefix).unwrap();
        wire[2] |= 128;
        let scope = q.len() + 11 + 4 + 3;
        for value in [0, bits - 1, bits, bits + 1, max] {
            let mut reply = wire.clone();
            reply[scope] = value;
            assert_eq!(
                crate::edns::finish_ecs(&request, &mut reply, &prefix).unwrap(),
                Some(value)
            );
            assert_eq!(reply.len(), q.len());
            assert_eq!(reply[11], 0);
        }
        wire[scope] = bits + 1;
        for (offset, value) in [
            (scope, max + 1),
            (scope - 1, bits - 1),
            (scope - 2, 3),
            (scope + 1, 0),
        ] {
            let mut reply = wire.clone();
            reply[offset] = value;
            assert!(crate::edns::finish_ecs(&request, &mut reply, &prefix).is_err());
        }
        let opt = q.len() + 11;
        let mut dup = wire.clone();
        dup.extend_from_slice(&wire[opt..]);
        let size = (dup.len() - opt) as u16;
        dup[opt - 2..opt].copy_from_slice(&size.to_be_bytes());
        assert!(crate::edns::finish_ecs(&request, &mut dup, &prefix).is_err());
    }
}

#[tokio::test]
async fn narrower_scope_is_returned_without_reusing_the_broader_key() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let plan = plan(addr, "manual 9.9.0.0/20", "keep");
    for (qname, scope) in [
        ("narrow.test", 24),
        ("same.test", 20),
        ("wide.test", 16),
        ("global.test", 0),
    ] {
        let query = build_dns_query_packet(13, qname, 1).unwrap();
        let mock = async {
            let mut buf = [0; 1024];
            for octet in 1..=if scope > 20 { 2 } else { 1 } {
                let (n, client) = socket.recv_from(&mut buf).await.unwrap();
                let request = &buf[..n];
                assert!(request.ends_with(&[0, 1, 20, 0, 9, 9, 0]));
                let mut response = a_response_for_query(request, [192, 0, 2, octet]);
                response[11] = 1;
                let mut opt = request[query.len()..].to_vec();
                opt[18] = scope;
                response.extend(opt);
                socket.send_to(&response, client).await.unwrap();
            }
        };
        let client = async {
            for i in 1..=2 {
                let reply = handle_resident_dns_udp_async(&plan, addr, &query)
                    .await
                    .unwrap();
                assert_eq!(reply[3] & 15, 0);
                assert_eq!(reply[11], 0);
                assert!(reply.ends_with(&[192, 0, 2, if scope > 20 { i } else { 1 }]));
            }
        };
        time::timeout(Duration::from_secs(2), async { tokio::join!(client, mock) })
            .await
            .unwrap();
    }
    assert_eq!(plan.cache.entry_count().unwrap(), 3);
    assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], 5);
}

#[tokio::test]
async fn refused_without_our_injection_is_not_retried() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let plain = build_dns_query_packet(51, "refused.example", 1).unwrap();
    let prefix = IpPrefix::new("9.9.9.0".parse().unwrap(), 24).unwrap();
    let ecs = crate::edns::ecs_query(&DnsPacketView::parse(&plain).unwrap(), &prefix).unwrap();
    for (mode, wire) in [("off", &plain), ("manual 8.8.8.0/24", &ecs)] {
        let plan = plan(addr, mode, "keep");
        let server = async {
            let mut buf = [0; 1024];
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[2..n], &wire[2..]);
            let mut reply = buf[..plain.len()].to_vec();
            reply[2] = 0x81;
            reply[3] = 0x85;
            reply[11] = 0;
            socket.send_to(&reply, peer).await.unwrap();
        };
        let (reply, ()) = time::timeout(Duration::from_secs(2), async {
            tokio::join!(handle_resident_dns_udp_async(&plan, addr, wire), server)
        })
        .await
        .unwrap();
        assert_eq!(reply.unwrap()[3] & 15, 5);
        assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], 1);
    }
}

#[tokio::test]
async fn strip_preserves_opt_out_and_never_extends_client_source() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let raw = build_dns_query_packet(25, "privacy.example", 1).unwrap();
    let req = DnsPacketView::parse(&raw).unwrap();
    for mode in ["off", "manual 9.9.11.0/24"] {
        let plan = plan(addr, mode, "strip");
        for ip in ["0.0.0.0", "::"] {
            let prefix = IpPrefix::new(ip.parse().unwrap(), 0).unwrap();
            let wire = crate::edns::ecs_query(&req, &prefix).unwrap();
            let sent = exchange(&plan, &socket, &wire, 1).await;
            assert_eq!(&sent[2..], &wire[2..]);
        }
        assert_eq!(plan.cache.entry_count().unwrap(), 0);
    }
    let plan = plan(addr, "manual 9.9.11.0/24", "strip");
    for (ip, bits, want) in [
        ("8.8.0.0", 16, Some(16)),
        ("8.8.0.0", 21, Some(21)),
        ("8.8.8.8", 32, Some(24)),
        ("2606:4700::", 48, None),
    ] {
        let client = IpPrefix::new(ip.parse().unwrap(), bits).unwrap();
        let wire = crate::edns::ecs_query(&req, &client).unwrap();
        let sent = exchange(&plan, &socket, &wire, 2).await;
        let view = DnsPacketView::parse(&sent).unwrap();
        match want {
            Some(n) => {
                let Prefix(masked, _) = Prefix::masked("9.9.11.0".parse().unwrap(), n).unwrap();
                let expected =
                    crate::edns::ecs_query(&req, &IpPrefix::new(masked, n).unwrap()).unwrap();
                assert_eq!(&sent[2..], &expected[2..]);
            }
            None => assert!(crate::edns::client_subnet(&view, true).unwrap().is_none()),
        }
    }
    assert_eq!(plan.cache.entry_count().unwrap(), 0);
}

async fn assert_exchanges(
    plan: &ResidentDnsPlan,
    socket: &UdpSocket,
    name: &str,
    expected: &[(bool, u8)],
) {
    let addr = socket.local_addr().unwrap();
    let query = build_dns_query_packet(11, name, 1).unwrap();
    let mock = async {
        let mut buf = [0; 1024];
        for &(want, code) in expected {
            let (n, client) = socket.recv_from(&mut buf).await.unwrap();
            let view = DnsPacketView::parse(&buf[..n]).unwrap();
            assert_eq!(
                crate::edns::client_subnet(&view, true).unwrap().is_some(),
                want
            );
            let mut response = if code == 0 {
                a_response_for_query(&buf[..n], [192, 0, 2, 7])
            } else {
                buf[..view.answer_offset()].to_vec()
            };
            response[11] = 0;
            response[2] = 0x81;
            response[3] = 0x80 | code;
            socket.send_to(&response, client).await.unwrap();
        }
    };
    let (result, ()) = time::timeout(Duration::from_secs(2), async {
        tokio::join!(handle_resident_dns_udp_async(plan, addr, &query), mock)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap()[3] & 15, expected.last().map_or(0, |e| e.1));
}

#[tokio::test]
async fn incompatible_uses_plain_partition_only_after_confirmed_fallback() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for code in [1, 4] {
        let plan = plan(socket.local_addr().unwrap(), "manual 8.8.8.0/24", "keep");
        for bad in ["bad1.example", "bad2.example"] {
            assert_exchanges(&plan, &socket, bad, &[(true, code), (false, code)]).await;
        }
        for q in ["a.example", "a.example", "b.example"] {
            assert_exchanges(&plan, &socket, q, &[(true, code), (false, 0)]).await;
        }
        assert_eq!(plan.cache.entry_count().unwrap(), 0);
        assert_exchanges(&plan, &socket, "c.example", &[(false, 0)]).await;
        assert_exchanges(&plan, &socket, "c.example", &[]).await;
        assert_eq!(plan.cache.entry_count().unwrap(), 1);
        let policy = plan.ecs.as_ref().unwrap();
        let prefix = Prefix("8.8.8.0".parse().unwrap(), 24);
        let key = DnsCacheKey {
            qname: "c.example.".into(),
            qtype: 1,
            qclass: 1,
            view_id: 0,
            ecs_tag: 0,
        };
        let cooldown::Decision::Trial(trial) = policy.cooldown.check(
            0,
            prefix,
            &key,
            std::time::Instant::now() + cooldown::PERIOD,
            true,
        ) else {
            panic!("not cooling")
        };
        policy.cooldown.recovered(0, prefix, &trial);
        assert_exchanges(&plan, &socket, "c.example", &[(true, 0)]).await;
        assert_eq!(plan.cache.entry_count().unwrap(), 2);
    }
}

#[tokio::test]
async fn refused_does_not_disable_an_unrelated_name() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let plan = plan(socket.local_addr().unwrap(), "manual 8.8.8.0/24", "keep");
    assert_exchanges(&plan, &socket, "one.example", &[(true, 5), (false, 0)]).await;
    assert_exchanges(&plan, &socket, "two.example", &[(true, 0)]).await;
    assert_exchanges(&plan, &socket, "one.example", &[(false, 0)]).await;
}

#[tokio::test]
async fn strip_limits_ipv6_on_non_octet_boundaries() {
    let socket = UdpSocket::bind("[::1]:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let plan = plan(addr, "manual 2606:4700:abcd:ee00::/56", "strip");
    let raw = build_dns_query_packet(56, "privacy.example", 1).unwrap();
    let req = DnsPacketView::parse(&raw).unwrap();
    for bits in [0, 47, 56, 64] {
        let ip = IpPrefix::new("2001:4860::".parse().unwrap(), bits).unwrap();
        let client = crate::edns::ecs_query(&req, &ip).unwrap();
        let sent = exchange(&plan, &socket, &client, 1).await;
        let prefix = IpPrefix::new("2606:4700:abcd:ee00::".parse().unwrap(), bits.min(56)).unwrap();
        let expected = crate::edns::ecs_query(&req, &prefix).unwrap();
        assert_eq!(&sent[2..], &expected[2..]);
    }
    assert_eq!(plan.cache.entry_count().unwrap(), 0);
}

impl policies::Slot {
    pub(in crate::runtime::ecs) fn test_auto() -> Self {
        Self {
            id: 0,
            mode: Mode::Auto,
            snapshots: Default::default(),
        }
    }
}

#[path = "ecs/policies.rs"]
mod policy_tests;

#[tokio::test]
async fn truncated_udp_falls_through_only_for_tcp_udp_with_the_same_single_ecs() {
    use tokio::net::TcpListener;
    for scheme in ["tcp+udp", "udp"] {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(addr).await.unwrap();
        let mut cfg = configured(addr, "enabled: 'true'\ndefault: 'manual:8.8.4.0/24'");
        cfg.dns.upstream[0] = format!("main:{scheme}://{addr}");
        let mut plan = ResidentDnsPlan::asis(0);
        plan.ecs = Policy::compile(&cfg).unwrap();
        let us = parse_dns_upstreams(&cfg, Duration::from_secs(30)).unwrap();
        plan.request_default_action =
            parse_request_default_action(&cfg.dns.routing.request.fallback, &us.by_tag).unwrap();
        let wire = build_dns_query_packet(0x8888, "tc.example", 1).unwrap();
        let expected = crate::edns::ecs_query(
            &DnsPacketView::parse(&wire).unwrap(),
            &IpPrefix::new("8.8.4.0".parse().unwrap(), 24).unwrap(),
        )
        .unwrap();
        let serve = async {
            let mut buf = [0; 512];
            let (n, c) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[2..n], &expected[2..]);
            let mut reply = wire.clone();
            reply[..2].copy_from_slice(&buf[..2]);
            reply[2..4].copy_from_slice(&0x8380u16.to_be_bytes());
            udp.send_to(&reply, c).await.unwrap();
            if let Ok(Ok((mut peer, _))) =
                time::timeout(Duration::from_millis(800), tcp.accept()).await
            {
                let mut p = vec![0; peer.read_u16().await.unwrap() as usize];
                peer.read_exact(&mut p).await.unwrap();
                assert_eq!(&p[2..], &expected[2..]);
                let reply = a_response_for_query(&p, [192, 0, 2, 1]);
                peer.write_u16(reply.len() as u16).await.unwrap();
                peer.write_all(&reply).await.unwrap();
                true
            } else {
                false
            }
        };
        let (result, retry) = time::timeout(Duration::from_secs(4), async {
            tokio::join!(handle_resident_dns_udp_async(&plan, addr, &wire), serve)
        })
        .await
        .unwrap();
        let response = result.unwrap();
        assert_eq!(retry, scheme == "tcp+udp");
        if retry {
            assert!(response.ends_with(&[192, 0, 2, 1]));
        } else {
            assert_ne!(response[2] & 2, 0);
        }
    }
}
