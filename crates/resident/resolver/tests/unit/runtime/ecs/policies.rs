use super::*;
struct Geo;
impl ResidentDnsGeodata for Geo {
    fn expand_request_qname_rules(
        &self,
        rules: &[RoutingRule],
    ) -> Result<Vec<RoutingRule>, String> {
        Ok(rules.to_vec())
    }
    fn expand_response_qname_rules(
        &self,
        rules: &[RoutingRule],
    ) -> Result<Vec<RoutingRule>, String> {
        Ok(rules.to_vec())
    }
    fn expand_response_ip_params(&self, params: &[Param]) -> Result<Vec<Param>, String> {
        Ok(params.to_vec())
    }
    fn shared_domain_set(
        &self,
        _: &str,
        values: Vec<String>,
    ) -> Result<::routing::SharedDomainSet, String> {
        ::routing::SharedDomainSet::new(values, ::routing::DomainKey::Full)
            .map_err(|e| e.to_string())
    }
}
fn config_for(addr: SocketAddr, rules: &str) -> Config {
    let text = format!(
        "global {{}}\nrouting {{}}\ndns {{\nupstream {{\nmain: 'udp://{addr}'\n}}\nresolver {{\nalias: 'main'\n}}\necs {{\nenabled: 'true'\ndefault: 'manual:8.8.8.0/24'\nupstream.main: 'manual:9.9.9.0/24'\nproxy_probe: 'https://8.8.8.8/ip'\n}}\nrouting {{\nrequest {{\n{rules}\n}}\n}}\n}}"
    );
    config::schema::build_config(&config::parser::parse_config(&text).unwrap()).unwrap()
}
fn build(cfg: &Config) -> Result<ResidentDnsPlan, String> {
    build_resident_dns_plan_with_refresh_interval(cfg, &Geo, Duration::from_secs(600))
}

#[tokio::test]
async fn logical_rule_and_fallback_preserve_wire_target_and_explicit_off() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cfg = config_for(
        server.local_addr().unwrap(),
        "qname(full:skip.example) -> route(main, ecs:'off')\nqname(full:one.example,full:two.example) && qtype(a,aaaa) -> route(alias, ecs:'manual:1.1.1.9/24')\nqname(full:old.example) -> main\nfallback: route(main, ecs:'manual:8.8.4.0/24')",
    );
    let plan = build(&cfg).unwrap();
    for (i, (name, expect)) in [
        ("skip.example", None),
        ("one.example", Some([1, 1, 1])),
        ("old.example", Some([9, 9, 9])),
        ("fallback.example", Some([8, 8, 4])),
    ]
    .into_iter()
    .enumerate()
    {
        let wire = build_dns_query_packet(i as u16, name, 1).unwrap();
        let sent = exchange(&plan, &server, &wire, i as u8).await;
        match expect {
            None => assert!(!sent.windows(4).any(|w| w == [0, 8, 0, 7])),
            Some(prefix) => assert!(sent.ends_with(&prefix), "{name}: {sent:?}"),
        }
    }
}
#[tokio::test]
async fn missing_target_does_not_use_transport_or_default() {
    let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let cfg = config_for(
        server.local_addr().unwrap(),
        "fallback: route(main, ecs:'node:42')",
    );
    let plan = build(&cfg).unwrap();
    let query = build_dns_query_packet(1, "node.example", 1).unwrap();
    let sent = exchange(&plan, &server, &query, 1).await;
    assert!(!sent.windows(4).any(|w| w == [0, 8, 0, 7]));
    for target in ["proxy_group:missing", "direct", "manual:10.0.0.1", "node:"] {
        let cfg = config_for(
            server.local_addr().unwrap(),
            &format!("fallback: route(main, ecs:'{target}')"),
        );
        assert!(build(&cfg).is_err(), "{target}");
    }
}

#[test]
fn tags_preserve_family_wide_clients_combinations_and_reload() {
    for raw in ["8.8.8.8", "2606:4700:1:2200::"] {
        let ip: IpAddr = raw.parse().unwrap();
        let p = Prefix(ip, if ip.is_ipv4() { 32 } else { 56 });
        assert_eq!(tags::decode(tags::encode(Some(p)).unwrap()), Some(p));
    }
    let p = Some(Prefix("2606:4700:1:2200::1".parse().unwrap(), 128));
    assert_eq!(tags::encode(p), None);
    assert_ne!(
        tags::encode(Some(Prefix("0.0.0.0".parse().unwrap(), 0))),
        Some(0)
    );
    let cfg = config_for("127.0.0.1:53".parse().unwrap(), "fallback: main");
    let first = Policy::compile(&cfg).unwrap().unwrap();
    let second = Policy::compile(&cfg).unwrap().unwrap();
    let combo = [(0, p), (1, None)];
    let tag = first.partition(&combo).unwrap();
    assert_ne!(tag, second.partition(&combo).unwrap());
    assert_eq!(tag, first.partition(&combo).unwrap());
    assert_ne!(tag, first.partition(&[(1, p), (0, None)]).unwrap());
    for i in 0..4200u128 {
        assert!(
            first
                .partition(&[(0, Some(Prefix(IpAddr::V6(i.into()), 128)))])
                .is_some()
        );
    }
    assert_ne!(tag, first.partition(&combo).unwrap());
    let prefix = Some(Prefix("8.8.4.0".parse().unwrap(), 24));
    assert_eq!(
        first.partition(&[(0, prefix), (1, prefix)]),
        tags::encode(prefix)
    );
}

#[test]
fn frozen_policy_and_inline_tag_survive_replacement() {
    let addr = "127.0.0.1:53".parse().unwrap();
    let cfg = config_for(
        addr,
        "qtype(a) -> route(main, ecs:'manual:1.1.1.0/24')\nfallback: route(main, ecs:'off')",
    );
    let plan = build(&cfg).unwrap();
    let wire = build_dns_query_packet(5, "test.example", 1).unwrap();
    let request = DnsPacketView::parse(&wire).unwrap();
    let base = DnsCacheKey::new("test.example", 1, 1);
    let (action, rule) = routing::request_decision(&plan, &base).unwrap();
    let mut key = response_cache::scoped_key(base, &request, action, addr);
    let session = plan
        .ecs
        .as_ref()
        .unwrap()
        .prepare(&plan, action, Instant::now(), &mut key, None, rule)
        .unwrap();
    drop(plan);
    let next = build(&config_for(addr, "fallback: main")).unwrap();
    let ResidentDnsRequestAction::Upstream(u) = &next.request_default_action else {
        panic!()
    };
    assert_ne!(
        next.ecs.as_ref().unwrap().policies.get(0, u).mode,
        session.policy.policies.get(rule, u).mode
    );
    assert_eq!(
        tags::decode(key.base.ecs_tag),
        Some(Prefix("1.1.1.0".parse().unwrap(), 24))
    );
}
