use super::*;

#[test]
fn resident_dns_plan_admits_request_qname_and_qtype_rules() {
    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://LOCAL_DNS_UPSTREAM'
            secondary: 'udp://127.0.0.1:53'
          }
          routing {
            request {
              qname(suffix: example.com) && qtype(a, aaaa) -> primary
              qtype(https) -> reject
              fallback: secondary
            }
          }
        }
        "#
    .replace("LOCAL_DNS_UPSTREAM", local_dns_upstream_authority());
    let config = parse_config(&input);
    let geodata = test_geodata();
    let plan = build_resident_dns_plan(&config, &geodata).unwrap();

    let view = DnsPacketView::parse(QUERY).unwrap();
    match select_request_action(&plan, &view).unwrap() {
        ResidentDnsRequestAction::Upstream(upstream) => {
            assert_eq!(upstream.tag, "primary");
        }
        other => panic!("expected primary upstream action, got {other:?}"),
    }

    let https_query = query_with_qtype(65);
    let view = DnsPacketView::parse(&https_query).unwrap();
    assert!(matches!(
        select_request_action(&plan, &view).unwrap(),
        ResidentDnsRequestAction::Reject
    ));
}

#[test]
fn resident_dns_plan_admits_request_negation_and_fallback_actions() {
    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://LOCAL_DNS_UPSTREAM'
          }
          routing {
            request {
              !qname(suffix: blocked.example) -> primary
              fallback: reject
            }
          }
        }
        "#
    .replace("LOCAL_DNS_UPSTREAM", local_dns_upstream_authority());
    let config = parse_config(&input);
    let geodata = test_geodata();
    let plan = build_resident_dns_plan(&config, &geodata).unwrap();

    let allowed = DnsPacketView::parse(QUERY).unwrap();
    match select_request_action(&plan, &allowed).unwrap() {
        ResidentDnsRequestAction::Upstream(upstream) => assert_eq!(upstream.tag, "primary"),
        other => panic!("expected negated qname to route to primary, got {other:?}"),
    }

    let blocked_query = build_dns_query_packet(0x1234, "www.blocked.example", DNS_QTYPE_A).unwrap();
    let blocked = DnsPacketView::parse(&blocked_query).unwrap();
    assert!(matches!(
        select_request_action(&plan, &blocked).unwrap(),
        ResidentDnsRequestAction::Reject
    ));

    let asis_input = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://LOCAL_DNS_UPSTREAM'
          }
          routing {
            request {
              qname(suffix: unmatched.example) -> primary
              fallback: asis
            }
          }
        }
        "#
    .replace("LOCAL_DNS_UPSTREAM", local_dns_upstream_authority());
    let asis_config = parse_config(&asis_input);
    let asis_plan = build_resident_dns_plan(&asis_config, &geodata).unwrap();
    assert!(matches!(
        select_request_action(&asis_plan, &allowed).unwrap(),
        ResidentDnsRequestAction::AsIs
    ));
}

#[test]
fn resident_dns_plan_admits_response_qname_qtype_upstream_and_ip_rules() {
    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://LOCAL_DNS_UPSTREAM'
            secondary: 'udp://127.0.0.1:53'
          }
          routing {
            request {
              fallback: primary
            }
            response {
              qname(suffix: example.com) && qtype(a) && upstream(primary) && ip(203.0.113.0/24) -> secondary
              fallback: accept
            }
          }
        }
        "#
        .replace("LOCAL_DNS_UPSTREAM", local_dns_upstream_authority());
    let config = parse_config(&input);
    let geodata = test_geodata();
    let plan = build_resident_dns_plan(&config, &geodata).unwrap();
    let request = DnsPacketView::parse(QUERY).unwrap();
    let primary = match select_request_action(&plan, &request).unwrap() {
        ResidentDnsRequestAction::Upstream(upstream) => upstream,
        other => panic!("expected primary upstream action, got {other:?}"),
    };

    match select_response_action(&plan, &request, &a_response([203, 0, 113, 42]), &primary).unwrap()
    {
        ResidentDnsResponseAction::Upstream(upstream) => {
            assert_eq!(upstream.tag, "secondary");
        }
        other => panic!("expected response reroute to secondary, got {other:?}"),
    }

    assert!(matches!(
        select_response_action(&plan, &request, &a_response([198, 51, 100, 42]), &primary).unwrap(),
        ResidentDnsResponseAction::Accept
    ));
}

#[test]
fn resident_dns_plan_admits_response_fallback_upstream() {
    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://LOCAL_DNS_UPSTREAM'
            secondary: 'udp://127.0.0.1:53'
          }
          routing {
            request {
              fallback: primary
            }
            response {
              qname(suffix: unmatched.example) -> accept
              fallback: secondary
            }
          }
        }
        "#
    .replace("LOCAL_DNS_UPSTREAM", local_dns_upstream_authority());
    let config = parse_config(&input);
    let geodata = test_geodata();
    let plan = build_resident_dns_plan(&config, &geodata).unwrap();
    let request = DnsPacketView::parse(QUERY).unwrap();
    let primary = match select_request_action(&plan, &request).unwrap() {
        ResidentDnsRequestAction::Upstream(upstream) => upstream,
        other => panic!("expected primary upstream action, got {other:?}"),
    };

    match select_response_action(&plan, &request, &a_response([203, 0, 113, 42]), &primary).unwrap()
    {
        ResidentDnsResponseAction::Upstream(upstream) => assert_eq!(upstream.tag, "secondary"),
        other => panic!("expected response fallback to secondary, got {other:?}"),
    }
}

#[test]
fn resident_dns_plan_admits_response_fallback_reject() {
    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://LOCAL_DNS_UPSTREAM'
          }
          routing {
            response {
              fallback: reject
            }
          }
        }
        "#
    .replace("LOCAL_DNS_UPSTREAM", local_dns_upstream_authority());
    let config = parse_config(&input);
    let geodata = test_geodata();
    let plan = build_resident_dns_plan(&config, &geodata).unwrap();
    let request = DnsPacketView::parse(QUERY).unwrap();
    assert!(matches!(
        select_response_action_for_upstream(
            &plan,
            &request,
            &a_response([203, 0, 113, 42]),
            DnsRequestOutboundIndex::ASIS,
        )
        .unwrap(),
        ResidentDnsResponseAction::Reject
    ));
}

#[test]
fn resident_dns_plan_rejects_bad_upstream_surface() {
    let duplicate = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://127.0.0.1:53'
            primary: 'tcp://127.0.0.1:53'
          }
          routing {
            request {
              fallback: primary
            }
          }
        }
        "#;
    let config = parse_config(duplicate);
    let geodata = test_geodata();
    let err = build_resident_dns_plan(&config, &geodata).unwrap_err();
    assert!(err.contains("duplicated DNS upstream tag"), "{err}");

    let unknown = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://127.0.0.1:53'
          }
          routing {
            request {
              fallback: missing
            }
          }
        }
        "#;
    let config = parse_config(unknown);
    let err = build_resident_dns_plan(&config, &geodata).unwrap_err();
    assert!(err.contains("references unknown upstream"), "{err}");

    let unsupported_scheme = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'doh://resolver.fixture.invalid/dns-query'
          }
          routing {
            request {
              fallback: primary
            }
          }
        }
        "#;
    let config = parse_config(unsupported_scheme);
    let err = build_resident_dns_plan(&config, &geodata).unwrap_err();
    assert!(err.contains("unsupported scheme doh"), "{err}");
}

#[test]
fn resident_dns_plan_admits_official_upstream_schemes() {
    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            udpup: 'udp://__DNS_UPSTREAM_IPV4__'
            tcpup: 'tcp://__DNS_UPSTREAM_HOST__'
            tcpudp: 'tcp+udp://__DNS_UPSTREAM_HOST__:53'
            udptcp: 'udp+tcp://__DNS_UPSTREAM_HOST__:53'
            tlsup: 'tls://__DNS_UPSTREAM_HOST__'
            httpsup: 'https://__DNS_UPSTREAM_HOST__/dns-query'
            quicup: 'quic://__DNS_UPSTREAM_HOST__'
            h3up: 'h3://__DNS_UPSTREAM_HOST__/custom'
            http3up: 'http3://[__DNS_UPSTREAM_IPV6__]/dns-query'
          }
          routing {
            request {
              fallback: h3up
            }
          }
        }
        "#
    .replace("__DNS_UPSTREAM_IPV4__", TEST_DNS_UPSTREAM_IPV4)
    .replace("__DNS_UPSTREAM_HOST__", TEST_DNS_UPSTREAM_HOST)
    .replace("__DNS_UPSTREAM_IPV6__", TEST_DNS_UPSTREAM_IPV6);
    let config = parse_config(&input);
    let geodata = test_geodata();
    let plan = build_resident_dns_plan(&config, &geodata).unwrap();
    assert_eq!(plan.request_actions.len(), 9);
    match plan.request_default_action {
        ResidentDnsRequestAction::Upstream(upstream) => {
            assert_eq!(upstream.tag, "h3up");
            assert_eq!(upstream.scheme, ResidentDnsUpstreamScheme::Http3);
            assert_eq!(
                upstream.target.authority.as_ref(),
                format!("{TEST_DNS_UPSTREAM_HOST}:443")
            );
            assert_eq!(upstream.path.as_ref(), "/custom");
        }
        other => panic!("expected h3 upstream fallback, got {other:?}"),
    }
}

#[test]
fn resident_dns_upstream_parser_applies_default_ports_and_paths() {
    let cases = vec![
        (
            "udp",
            format!("udp://{TEST_DNS_UPSTREAM_IPV4}"),
            ResidentDnsUpstreamScheme::Udp,
            format!("{TEST_DNS_UPSTREAM_IPV4}:53"),
            TEST_DNS_UPSTREAM_IPV4.to_owned(),
            53,
            "",
        ),
        (
            "tcp",
            format!("tcp://{TEST_DNS_UPSTREAM_HOST}"),
            ResidentDnsUpstreamScheme::Tcp,
            format!("{TEST_DNS_UPSTREAM_HOST}:53"),
            TEST_DNS_UPSTREAM_HOST.to_owned(),
            53,
            "",
        ),
        (
            "tcp+udp",
            format!("tcp+udp://{TEST_DNS_UPSTREAM_HOST}"),
            ResidentDnsUpstreamScheme::TcpUdp,
            format!("{TEST_DNS_UPSTREAM_HOST}:53"),
            TEST_DNS_UPSTREAM_HOST.to_owned(),
            53,
            "",
        ),
        (
            "udp+tcp",
            format!("udp+tcp://{TEST_DNS_UPSTREAM_HOST}"),
            ResidentDnsUpstreamScheme::TcpUdp,
            format!("{TEST_DNS_UPSTREAM_HOST}:53"),
            TEST_DNS_UPSTREAM_HOST.to_owned(),
            53,
            "",
        ),
        (
            "tls",
            format!("tls://{TEST_DNS_UPSTREAM_HOST}"),
            ResidentDnsUpstreamScheme::Tls,
            format!("{TEST_DNS_UPSTREAM_HOST}:853"),
            TEST_DNS_UPSTREAM_HOST.to_owned(),
            853,
            "",
        ),
        (
            "https",
            format!("https://{TEST_DNS_UPSTREAM_HOST}"),
            ResidentDnsUpstreamScheme::Https,
            format!("{TEST_DNS_UPSTREAM_HOST}:443"),
            TEST_DNS_UPSTREAM_HOST.to_owned(),
            443,
            DNS_DEFAULT_DOH_PATH,
        ),
        (
            "quic",
            format!("quic://{TEST_DNS_UPSTREAM_HOST}"),
            ResidentDnsUpstreamScheme::Quic,
            format!("{TEST_DNS_UPSTREAM_HOST}:853"),
            TEST_DNS_UPSTREAM_HOST.to_owned(),
            853,
            "",
        ),
        (
            "h3",
            format!("h3://{TEST_DNS_UPSTREAM_HOST}/custom"),
            ResidentDnsUpstreamScheme::Http3,
            format!("{TEST_DNS_UPSTREAM_HOST}:443"),
            TEST_DNS_UPSTREAM_HOST.to_owned(),
            443,
            "/custom",
        ),
        (
            "http3",
            format!("http3://[{TEST_DNS_UPSTREAM_IPV6}]"),
            ResidentDnsUpstreamScheme::Http3,
            format!("[{TEST_DNS_UPSTREAM_IPV6}]:443"),
            TEST_DNS_UPSTREAM_IPV6.to_owned(),
            443,
            DNS_DEFAULT_DOH_PATH,
        ),
    ];
    for (tag, link, scheme, authority, host, port, path) in cases {
        let upstream = parse_dns_upstream(0, tag, &link, test_fallback_resolver(), 0).unwrap();
        assert_eq!(upstream.scheme, scheme, "{tag}");
        assert_eq!(upstream.target.authority.as_ref(), authority, "{tag}");
        assert_eq!(upstream.target.host, host, "{tag}");
        assert_eq!(upstream.target.port, port, "{tag}");
        assert_eq!(upstream.path.as_ref(), path, "{tag}");
    }
}

#[test]
fn resident_dns_upstream_groups_validate_members_and_keep_request_and_response_indexes_separate() {
    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            one: 'udp://127.0.0.1:5301'
            two: 'udp://127.0.0.1:5302'
            three: 'udp://127.0.0.1:5303'
          }
          routing {
            request {
              qtype(a) -> staggered(three,two,one)
              fallback: parallel(one,two,three)
            }
            response {
              upstream(three) -> two
              fallback: accept
            }
          }
        }
    "#;
    let geodata = test_geodata();
    let plan = build_resident_dns_plan(&parse_config(input), &geodata).unwrap();
    let request = DnsPacketView::parse(QUERY).unwrap();
    assert!(matches!(
        select_request_action(&plan, &request).unwrap(),
        ResidentDnsRequestAction::Group(_)
    ));
    assert_eq!(plan.request_actions.len(), 5);
    assert_eq!(plan.response_actions.len(), 3);
    for invalid in [
        "parallel(one)",
        "parallel(one,one)",
        "parallel(one,missing)",
        "parallel(one,reject)",
        "parallel(one,k:two)",
        "staggered(one,asis)",
    ] {
        assert!(
            build_resident_dns_plan(
                &parse_config(&input.replace("parallel(one,two,three)", invalid)),
                &geodata
            )
            .is_err(),
            "{invalid}"
        );
    }
}
