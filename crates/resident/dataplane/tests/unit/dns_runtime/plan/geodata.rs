use super::*;

#[test]
fn resident_dns_qname_geosite_uses_shared_domain_store_for_any_code() {
    let root = test_asset_root("shared-geosite");
    write_asset(
        &root,
        "test-geosite.dat",
        geosite_list(&[geosite_entry("streaming", &[(2, "example.com", &[][..])])]),
    );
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
              qname(ext:'test-geosite:streaming') -> primary
              fallback: secondary
            }
          }
        }
        "#
    .replace("LOCAL_DNS_UPSTREAM", local_dns_upstream_authority());
    let config = parse_config(&input);
    let geodata = ResidentGeodataStore::new([root]);

    let plan = build_resident_dns_plan(&config, &geodata).unwrap();
    assert_eq!(geodata.shared_domain_set_count(), 1);
    let view = DnsPacketView::parse(QUERY).unwrap();
    match select_request_action(&plan, &view).unwrap() {
        ResidentDnsRequestAction::Upstream(upstream) => assert_eq!(upstream.tag, "primary"),
        other => panic!("expected primary upstream action, got {other:?}"),
    }

    let _second = build_resident_dns_plan(&config, &geodata).unwrap();
    assert_eq!(geodata.shared_domain_set_count(), 1);
}

#[test]
fn resident_dns_request_qname_geodata_matrix_matches_go_surface() {
    let root = test_asset_root("request-geodata-matrix");
    write_asset(
        &root,
        "geosite.dat",
        geosite_list(&[geosite_entry(
            "streaming",
            &[(2, "media.example.test", &[][..])],
        )]),
    );
    write_asset(
        &root,
        "test-geosite.dat",
        geosite_list(&[geosite_entry(
            "regional",
            &[
                (2, "example.com", &["cn"][..]),
                (2, "ignored.example.test", &["other"][..]),
            ],
        )]),
    );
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
              qname(geosite:streaming) -> primary
              qname(ext:'test-geosite:regional@cn') -> secondary
              fallback: reject
            }
          }
        }
        "#
    .replace("LOCAL_DNS_UPSTREAM", local_dns_upstream_authority());
    let config = parse_config(&input);
    let geodata = ResidentGeodataStore::new([root]);
    let plan = build_resident_dns_plan(&config, &geodata).unwrap();

    let media_query =
        build_dns_query_packet(0x1234, "www.media.example.test", DNS_QTYPE_A).unwrap();
    let media = DnsPacketView::parse(&media_query).unwrap();
    match select_request_action(&plan, &media).unwrap() {
        ResidentDnsRequestAction::Upstream(upstream) => assert_eq!(upstream.tag, "primary"),
        other => panic!("expected geosite request route to primary, got {other:?}"),
    }

    let example = DnsPacketView::parse(QUERY).unwrap();
    match select_request_action(&plan, &example).unwrap() {
        ResidentDnsRequestAction::Upstream(upstream) => assert_eq!(upstream.tag, "secondary"),
        other => panic!("expected ext geosite request route to secondary, got {other:?}"),
    }

    let ignored_query =
        build_dns_query_packet(0x1234, "ignored.example.test", DNS_QTYPE_A).unwrap();
    let ignored = DnsPacketView::parse(&ignored_query).unwrap();
    assert!(matches!(
        select_request_action(&plan, &ignored).unwrap(),
        ResidentDnsRequestAction::Reject
    ));
}

#[test]
fn resident_dns_response_geodata_matrix_matches_go_surface() {
    let root = test_asset_root("response-geodata-matrix");
    write_asset(
        &root,
        "geosite.dat",
        geosite_list(&[geosite_entry(
            "apple",
            &[
                (2, "weather.example.test", &["cn"][..]),
                (2, "ignored.example.test", &["other"][..]),
            ],
        )]),
    );
    write_asset(
        &root,
        "geoip.dat",
        geoip_list(&[geoip_entry(
            "private",
            &[(&[203, 0, 113, 0][..], 24)],
            false,
        )]),
    );
    write_asset(
        &root,
        "test-geoip.dat",
        geoip_list(&[geoip_entry(
            "custom",
            &[(&[198, 51, 100, 0][..], 24)],
            false,
        )]),
    );
    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://LOCAL_DNS_UPSTREAM'
            secondary: 'udp://127.0.0.1:53'
            tertiary: 'udp://127.0.0.2:53'
            quaternary: 'udp://127.0.0.3:53'
          }
          routing {
            request {
              fallback: primary
            }
            response {
              qname(geosite:apple@cn) -> secondary
              ip(geoip:private) -> tertiary
              ip(ext:'test-geoip:custom') -> quaternary
              fallback: accept
            }
          }
        }
        "#
    .replace("LOCAL_DNS_UPSTREAM", local_dns_upstream_authority());
    let config = parse_config(&input);
    let geodata = ResidentGeodataStore::new([root]);
    let plan = build_resident_dns_plan(&config, &geodata).unwrap();
    let primary = match &plan.request_default_action {
        ResidentDnsRequestAction::Upstream(upstream) => upstream.clone(),
        other => panic!("expected primary request fallback, got {other:?}"),
    };

    let weather_query =
        build_dns_query_packet(0x1234, "weather.example.test", DNS_QTYPE_A).unwrap();
    let weather = DnsPacketView::parse(&weather_query).unwrap();
    match select_response_action(
        &plan,
        &weather,
        &a_response_for_query(&weather_query, [192, 0, 2, 42]),
        &primary,
    )
    .unwrap()
    {
        ResidentDnsResponseAction::Upstream(upstream) => assert_eq!(upstream.tag, "secondary"),
        other => panic!("expected response qname geosite route to secondary, got {other:?}"),
    }

    let example = DnsPacketView::parse(QUERY).unwrap();
    match select_response_action(&plan, &example, &a_response([203, 0, 113, 42]), &primary).unwrap()
    {
        ResidentDnsResponseAction::Upstream(upstream) => assert_eq!(upstream.tag, "tertiary"),
        other => panic!("expected response geoip route to tertiary, got {other:?}"),
    }
    match select_response_action(&plan, &example, &a_response([198, 51, 100, 42]), &primary)
        .unwrap()
    {
        ResidentDnsResponseAction::Upstream(upstream) => assert_eq!(upstream.tag, "quaternary"),
        other => panic!("expected response ext geoip route to quaternary, got {other:?}"),
    }
    assert!(matches!(
        select_response_action(&plan, &example, &a_response([192, 0, 2, 42]), &primary).unwrap(),
        ResidentDnsResponseAction::Accept
    ));
}

fn geosite_list(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        push_field_bytes(&mut out, 1, entry);
    }
    out
}

fn geoip_list(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        push_field_bytes(&mut out, 1, entry);
    }
    out
}

fn geoip_entry(code: &str, cidrs: &[(&[u8], u64)], inverse_match: bool) -> Vec<u8> {
    let mut out = Vec::new();
    push_field_string(&mut out, 1, code);
    for (ip, prefix) in cidrs {
        let mut cidr = Vec::new();
        push_field_bytes(&mut cidr, 1, ip);
        push_field_varint(&mut cidr, 2, *prefix);
        push_field_bytes(&mut out, 2, &cidr);
    }
    if inverse_match {
        push_field_varint(&mut out, 3, 1);
    }
    out
}

fn geosite_entry(code: &str, domains: &[(u64, &str, &[&str])]) -> Vec<u8> {
    let mut out = Vec::new();
    push_field_string(&mut out, 1, code);
    for (domain_type, value, attrs) in domains {
        push_field_bytes(&mut out, 2, &domain_entry(*domain_type, value, attrs));
    }
    out
}

fn domain_entry(domain_type: u64, value: &str, attrs: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    push_field_varint(&mut out, 1, domain_type);
    push_field_string(&mut out, 2, value);
    for attr in attrs {
        let mut attribute = Vec::new();
        push_field_string(&mut attribute, 1, attr);
        push_field_bytes(&mut out, 3, &attribute);
    }
    out
}

fn push_field_string(out: &mut Vec<u8>, field: u64, value: &str) {
    push_field_bytes(out, field, value.as_bytes());
}

fn push_field_bytes(out: &mut Vec<u8>, field: u64, value: &[u8]) {
    push_varint(out, (field << 3) | 2);
    push_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

fn push_field_varint(out: &mut Vec<u8>, field: u64, value: u64) {
    push_varint(out, field << 3);
    push_varint(out, value);
}

fn push_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

#[path = "response_groups.rs"]
mod response_groups;
