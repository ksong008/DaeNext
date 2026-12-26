use super::*;
use tokio::net::UdpSocket;

const POLICY: &str = r#"
    upstream(world) -> accept
    ip(geoip:cn) -> accept
    ip(0.0.0.0/0,'::/0') -> world
    fallback: accept
"#;

struct Lab {
    sockets: [UdpSocket; 4],
    plan: ResidentDnsPlan,
}

impl Lab {
    async fn new(request: &str, strategy: &str, response: &str) -> Self {
        let mut servers = Vec::new();
        for _ in 0..4 {
            servers.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        }
        let sockets: [UdpSocket; 4] = servers.try_into().unwrap();
        let [a, b, c, d] = sockets.each_ref().map(|s| s.local_addr().unwrap());
        let input = format!(
            r#"
            global {{}}
            routing {{}}
            dns {{
              upstream {{
                a: 'udp://{a}'
                b: 'udp://{b}'
                c: 'udp://{c}'
                d: 'udp://{d}'
              }}
              resolver {{
                domestic: 'parallel(a,b)'
                world: '{strategy}(c,d)'
              }}
              routing {{
                request {{
                  fallback: {request}
                }}
                response {{
                  {response}
                }}
              }}
            }}
        "#
        );
        let root = test_asset_root("response-groups");
        write_asset(
            &root,
            "geoip.dat",
            geoip_list(&[geoip_entry("cn", &[(&[192, 0, 2, 0], 24)], false)]),
        );
        let store = ResidentGeodataStore::new([root.clone()]);
        let plan = build_resident_dns_plan(&parse_config(&input), &store).unwrap();
        fs::remove_dir_all(root).unwrap();
        Self { sockets, plan }
    }

    async fn query(&self, query: &[u8]) -> Result<ResidentDnsQueryResult, String> {
        let dst = self.sockets[0].local_addr().unwrap();
        time::timeout(
            Duration::from_secs(2),
            handle_resident_dns_local_trace_async(&self.plan, dst, query),
        )
        .await
        .expect("DNS response race stalled")
    }

    async fn reply(&self, index: usize, address: &str, delay: u64) {
        self.send_response(index, Some(address), 0, delay).await
    }

    async fn send_response(&self, index: usize, address: Option<&str>, rcode: u8, delay: u64) {
        let server = &self.sockets[index];
        let mut packet = [0; 1232];
        let (n, client) = time::timeout(Duration::from_secs(2), server.recv_from(&mut packet))
            .await
            .expect("no upstream request")
            .unwrap();
        let mut wire = dns_pressure_response_for_query(
            &packet[..n],
            address.unwrap_or("192.0.2.1").parse().unwrap(),
            60,
        );
        if address.is_none() {
            wire[3] |= rcode;
            wire[7] = 0;
            wire.truncate(DnsPacketView::parse(&packet[..n]).unwrap().answer_offset());
        }
        if delay > 0 {
            time::sleep(Duration::from_millis(delay)).await;
        }
        server.send_to(&wire, client).await.unwrap();
    }

    fn check_exchanges(&self, expected: u64) {
        assert_eq!(
            self.plan.cache.cache_metrics()["upstreamExchanges"],
            expected
        );
        for server in &self.sockets {
            assert_eq!(
                server.try_recv(&mut [0; 1232]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
    }
}

#[tokio::test]
async fn non_cn_pair_starts_one_parallel_group_and_caches_only_the_winner() {
    let lab = Lab::new("domestic", "parallel", POLICY).await;
    assert_eq!(lab.plan.request_actions.len(), 5);
    assert_eq!(lab.plan.response_actions.len(), 5);
    let mut second = QUERY.to_vec();
    second[1] += 1;
    let (leader, follower, _, _, _, _) = tokio::join!(
        lab.query(QUERY),
        lab.query(&second),
        lab.reply(0, "198.51.100.1", 0),
        lab.reply(1, "198.51.100.2", 0),
        lab.send_response(2, None, 2, 0),
        lab.reply(3, "203.0.113.4", 15)
    );
    let replies = [leader.unwrap(), follower.unwrap()];
    for (reply, question) in replies.iter().zip([QUERY, &second]) {
        assert!(reply.response.ends_with(&[203, 0, 113, 4]));
        assert_eq!(reply.response[..2], question[..2]);
    }
    let trace = &replies
        .iter()
        .find(|r| r.trace.reroutes == 1)
        .unwrap()
        .trace;
    assert_eq!(trace.upstream.as_deref(), Some("d"));
    assert_eq!(trace.upstream_chain.len(), 2);
    assert_eq!(trace.response_routing, "accept");
    let cached = lab.query(QUERY).await.unwrap();
    assert_eq!(cached.trace.cache, "hit");
    assert!(cached.response.ends_with(&[203, 0, 113, 4]));
    assert_eq!(lab.plan.cache.entry_count().unwrap(), 1);
    lab.check_exchanges(4);
}

#[tokio::test]
async fn slightly_later_cn_answer_avoids_external_queries() {
    let lab = Lab::new("domestic", "parallel", POLICY).await;
    let (answer, _, _) = tokio::join!(
        lab.query(QUERY),
        lab.reply(0, "198.51.100.1", 0),
        lab.reply(1, "192.0.2.2", 20)
    );
    let result = answer.unwrap();
    assert_eq!(result.trace.reroutes, 0);
    assert!(result.response.ends_with(&[192, 0, 2, 2]));
    lab.check_exchanges(2);
}

#[tokio::test]
async fn silent_sibling_cannot_consume_the_redirect_deadline() {
    let lab = Lab::new("domestic", "staggered", POLICY).await;
    let (answer, _, _) = tokio::join!(
        lab.query(QUERY),
        lab.reply(0, "198.51.100.1", 0),
        lab.reply(2, "203.0.113.1", 0)
    );
    assert!(answer.unwrap().response.ends_with(&[203, 0, 113, 1]));
    // This socket intentionally received a query without sending a reply.
    let mut packet = [0; 1232];
    let n = lab.sockets[1].try_recv(&mut packet).unwrap();
    assert_eq!(&packet[12..n], &QUERY[12..]);
    lab.check_exchanges(3);
}

#[tokio::test]
async fn named_fallback_ordered_uses_its_primary_even_if_secondary_arrives_first() {
    let lab = Lab::new("a", "ordered", "upstream(c,d) -> accept\nfallback: world").await;
    let (answer, _, _, _) = tokio::join!(
        lab.query(QUERY),
        lab.reply(0, "198.51.100.1", 0),
        lab.reply(2, "203.0.113.1", 25),
        lab.reply(3, "203.0.113.2", 0)
    );
    let result = answer.unwrap();
    assert!(result.response.ends_with(&[203, 0, 113, 1]));
    assert_eq!(result.trace.upstream_chain, ["a", "c"]);
    lab.check_exchanges(3);
}

#[tokio::test]
async fn inline_staggered_fallback_recovers_on_failure_for_aaaa() {
    let lab = Lab::new(
        "a",
        "parallel",
        "upstream(world) -> accept\nfallback: staggered(c,d)",
    )
    .await;
    let v6 = query_with_qtype(28);
    let (answer, _, _, _) = tokio::join!(
        lab.query(&v6),
        lab.reply(0, "2001:db8::1", 0),
        lab.send_response(2, None, 2, 0),
        lab.reply(3, "2001:db8::2", 0)
    );
    let result = answer.unwrap();
    assert!(
        result.response.ends_with(
            &"2001:db8::2"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        )
    );
    assert_eq!(result.trace.upstream_chain, ["a", "d"]);
    lab.check_exchanges(3);
}

#[tokio::test]
async fn empty_answer_does_not_match_address_rule() {
    let lab = Lab::new("a", "parallel", POLICY).await;
    for rcode in [0, 3] {
        let (answer, _) = tokio::join!(lab.query(QUERY), lab.send_response(0, None, rcode, 0));
        let result = answer.unwrap();
        assert_eq!(result.response[7], 0);
        assert_eq!(result.response[3] & 15, rcode);
        assert_eq!(result.trace.reroutes, 0);
    }
    lab.check_exchanges(2);
}

#[tokio::test]
async fn group_cycle_stops_before_relaunch_and_never_publishes() {
    let lab = Lab::new(
        "domestic",
        "parallel",
        "upstream(world) -> parallel(a,b)\nfallback: world",
    )
    .await;
    let (answer, _, _, _, _) = tokio::join!(
        lab.query(QUERY),
        lab.reply(0, "198.51.100.1", 0),
        lab.reply(1, "198.51.100.2", 0),
        lab.reply(2, "203.0.113.1", 0),
        lab.reply(3, "203.0.113.2", 0)
    );
    assert!(answer.unwrap_err().contains("cycle"));
    assert_eq!(lab.plan.cache.entry_count().unwrap(), 0);
    lab.check_exchanges(4);
}

#[tokio::test]
async fn secondary_failure_does_not_publish_the_intermediate_address() {
    let lab = Lab::new("a", "parallel", POLICY).await;
    let (answer, _, _, _) = tokio::join!(
        lab.query(QUERY),
        lab.reply(0, "198.51.100.1", 0),
        lab.send_response(2, None, 2, 0),
        lab.send_response(3, None, 2, 0)
    );
    let answer = answer.unwrap();
    assert_eq!(answer.response[3] & 15, 2);
    assert_eq!(lab.plan.cache.entry_count().unwrap(), 0);
    let next = lab.query(QUERY).await.unwrap();
    assert_eq!(next.response[3] & 15, 2);
    lab.check_exchanges(3);
}

#[tokio::test]
async fn response_group_can_be_selected_by_a_single_upstream_reroute() {
    let lab = Lab::new(
        "a",
        "parallel",
        "upstream(a) -> b\nupstream(b) -> parallel(c,d)\nfallback: accept",
    )
    .await;
    let (answer, _, _, _, _) = tokio::join!(
        lab.query(QUERY),
        lab.reply(0, "198.51.100.1", 0),
        lab.reply(1, "198.51.100.2", 0),
        lab.reply(2, "203.0.113.1", 20),
        lab.reply(3, "203.0.113.2", 0)
    );
    let result = answer.unwrap();
    assert_eq!(result.trace.reroutes, 2);
    assert_eq!(result.trace.upstream_chain, ["a", "b", "d"]);
    lab.check_exchanges(4);
}

#[test]
fn rejects_invalid_response_actions_and_preserves_member_indexes() {
    let input = r#"
      global {}
      routing {}
      dns {
        upstream {
          a: 'udp://127.0.0.1:5301'
          b: 'udp://127.0.0.1:5302'
          dup: 'udp://127.0.0.1:5301'
        }
        routing {
          request { fallback: a }
          response {
            upstream(a) -> parallel(a,b)
            fallback: parallel(a,b)
          }
        }
      }
    "#;
    let build = |text: &str| build_resident_dns_plan(&parse_config(text), &test_geodata());
    let plan = build(input).unwrap();
    assert_eq!(plan.response_actions.len(), 4);
    assert!(matches!(
        &plan.response_default_action,
        ResidentDnsResponseAction::Group(_)
    ));
    for invalid in [
        "parallel(a)",
        "parallel(a,a)",
        "parallel(a,dup)",
        "staggered(a,unknown)",
        "ordered(a,asis)",
        "ordered(reject,b)",
        "parallel(key:a,b)",
        "other(a,b)",
    ] {
        for prefix in ["-> ", "fallback: "] {
            let config = input.replace(
                &format!("{prefix}parallel(a,b)"),
                &format!("{prefix}{invalid}"),
            );
            assert!(build(&config).is_err(), "{config}");
        }
    }
}

#[test]
fn response_action_index_cannot_alias_reserved_accept() {
    let mut cfg = parse_config(
        "global {}\nrouting {}\ndns { routing { response { fallback: parallel(s0,s1) } } }",
    );
    cfg.dns.upstream = (0..252)
        .map(|i| format!("s{i}:udp://127.0.0.1:{}", 5000 + i))
        .collect();
    let err = build_resident_dns_plan(&cfg, &test_geodata()).unwrap_err();
    assert!(err.contains("too many DNS response actions"), "{err}");
    cfg.dns.upstream.pop();
    assert!(build_resident_dns_plan(&cfg, &test_geodata()).is_ok());
}

#[tokio::test]
async fn single_and_group_redirects_share_the_same_limit() {
    let lab = Lab::new(
        "a",
        "parallel",
        "upstream(a) -> b\nupstream(b) -> world\nupstream(world) -> a\nfallback: accept",
    )
    .await;
    let (answer, _, _, _, _) = tokio::join!(
        lab.query(QUERY),
        async {
            for _ in 0..3 {
                lab.reply(0, "198.51.100.1", 0).await;
            }
        },
        lab.reply(1, "198.51.100.2", 0),
        lab.reply(2, "203.0.113.1", 0),
        lab.reply(3, "203.0.113.2", 0)
    );
    assert!(answer.unwrap_err().contains("reroute limit"));
    assert_eq!(lab.plan.cache.entry_count().unwrap(), 0);
    // a -> b -> (c -> a, d -> a). Neither branch can start a fifth hop.
    lab.check_exchanges(6);
}

#[tokio::test]
async fn learned_fast_redirects_still_allow_a_slightly_later_cn_answer() {
    let lab = Lab::new("domestic", "parallel", POLICY).await;
    for i in 0..10 {
        let mut query = QUERY.to_vec();
        query[13] = b'a' + i;
        let (result, _, _) = tokio::join!(
            lab.query(&query),
            lab.reply(0, "198.51.100.1", 0),
            lab.reply(1, "192.0.2.2", if i == 9 { 12 } else { 2 })
        );
        assert!(result.unwrap().response.ends_with(&[192, 0, 2, 2]));
    }
    lab.check_exchanges(20);
}

#[test]
fn legacy_request_alias_does_not_shadow_accept_in_responses() {
    let input = r#"
      global {}
      routing {}
      dns {
        upstream { a: 'udp://127.0.0.1:5301' }
        resolver { accept: 'a' }
        routing {
          request { fallback: accept }
          response {
            upstream(accept) -> accept
            fallback: accept
          }
        }
      }
    "#;
    let plan = build_resident_dns_plan(&parse_config(input), &test_geodata()).unwrap();
    assert!(matches!(
        plan.response_default_action,
        ResidentDnsResponseAction::Accept
    ));
}

#[tokio::test]
async fn wide_response_race_reaches_last_member_and_recovers_truncation() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Hold replies until the entire stage has reached the wire. The old
    // shared allowance stopped before the last member of the second group.
    const WIDTH: usize = 8;
    let mut servers = Vec::new();
    let mut upstreams = String::new();
    for i in 0..WIDTH * 2 {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        upstreams.push_str(&format!(
            "s{i}: 'tcp+udp://{}'\n",
            socket.local_addr().unwrap()
        ));
        servers.push(socket);
    }
    let tcp = TcpListener::bind(servers.last().unwrap().local_addr().unwrap())
        .await
        .unwrap();
    let members = |start| {
        (start..start + WIDTH)
            .map(|i| format!("s{i}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    let input = format!(
        r#"
        global {{}}
        routing {{}}
        dns {{
          upstream {{
            {upstreams}
          }}
          resolver {{
            left: 'parallel({})'
            right: 'parallel({})'
          }}
          routing {{
            request {{ fallback: left }}
            response {{
              upstream(left) -> right
              fallback: accept
            }}
          }}
        }}
    "#,
        members(0),
        members(WIDTH)
    );
    let plan = build_resident_dns_plan(&parse_config(&input), &test_geodata()).unwrap();
    let dst = servers[0].local_addr().unwrap();
    let replies = async {
        for start in [0, WIDTH] {
            let mut pending = Vec::new();
            for (i, socket) in servers.iter().enumerate().skip(start).take(WIDTH) {
                let mut wire = [0; 1232];
                let (n, peer) = socket.recv_from(&mut wire).await.unwrap();
                let mut answer =
                    dns_pressure_response_for_query(&wire[..n], "192.0.2.1".parse().unwrap(), 60);
                // No other member of the second group can win.
                if start != 0 {
                    answer[7] = 0;
                    answer.truncate(DnsPacketView::parse(&wire[..n]).unwrap().answer_offset());
                    if i + 1 == WIDTH * 2 {
                        answer[2] |= 2;
                    } else {
                        answer[3] |= 2;
                    }
                }
                pending.push((socket, peer, answer));
            }
            for (socket, peer, answer) in pending {
                socket.send_to(&answer, peer).await.unwrap();
            }
        }
        let (mut stream, _) = tcp.accept().await.unwrap();
        let n = stream.read_u16().await.unwrap() as usize;
        let mut wire = vec![0; n];
        stream.read_exact(&mut wire).await.unwrap();
        let answer = dns_pressure_response_for_query(&wire, "203.0.113.15".parse().unwrap(), 60);
        stream.write_u16(answer.len() as u16).await.unwrap();
        stream.write_all(&answer).await.unwrap();
    };
    let (result, ()) = time::timeout(Duration::from_secs(4), async {
        tokio::join!(
            handle_resident_dns_local_trace_async(&plan, dst, QUERY),
            replies
        )
    })
    .await
    .expect("every member and the final TCP fallback must run");
    let result = result.unwrap();
    assert_eq!(result.trace.reroutes, 1);
    assert_eq!(result.trace.upstream.as_deref(), Some("s15"));
    assert!(result.response.ends_with(&[203, 0, 113, 15]));
    let cached = handle_resident_dns_local_trace_async(&plan, dst, QUERY)
        .await
        .unwrap();
    assert_eq!(cached.trace.cache, "hit");
    assert!(cached.response.ends_with(&[203, 0, 113, 15]));
    assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], WIDTH * 2);
}
