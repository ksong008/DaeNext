use super::*;

#[test]
fn resident_dns_forwarder_cache_reuses_doq_by_upstream_and_mark() {
    let cache = test_resident_dns_forwarder_cache();
    let upstream = parse_dns_upstream(
        0,
        "quic",
        &format!("quic://{TEST_DNS_UPSTREAM_HOST}"),
        test_fallback_resolver(),
        0,
    )
    .unwrap();
    let first = cache.quic_forwarder(&upstream, 0x1234).unwrap();
    let second = cache.quic_forwarder(&upstream, 0x1234).unwrap();
    let different_mark = cache.quic_forwarder(&upstream, 0x5678).unwrap();

    assert!(Arc::ptr_eq(&first, &second));
    assert!(!Arc::ptr_eq(&first, &different_mark));
    assert_eq!(cache.len(), 2);
}

#[test]
fn resident_dns_forwarder_cache_reuses_proxy_udp_by_selection() {
    let config = dns_upstream_routing_config(
        r#"
            domain(full: __DNS_UPSTREAM_HOST__) -> proxy
            fallback: direct
            "#
        .replace("__DNS_UPSTREAM_HOST__", TEST_DNS_UPSTREAM_HOST)
        .as_str(),
    );
    let (router, upstream, _) = dns_upstream_router_for_config(&config);
    let target = test_dns_upstream_target_v4();
    let selection =
        select_single_test_dns_upstream_target(&config, router, &upstream, target, L4Proto::Udp);
    let ResidentDnsUpstreamSelection::Proxy { binding } = &selection else {
        panic!("expected proxied DNS upstream selection");
    };
    let cache = test_resident_dns_forwarder_cache();
    let first = cache
        .proxy_udp_forwarder(&upstream, target, binding.clone(), &selection)
        .unwrap();
    let second = cache
        .proxy_udp_forwarder(&upstream, target, binding.clone(), &selection)
        .unwrap();
    let different_target = cache
        .proxy_udp_forwarder(
            &upstream,
            test_dns_upstream_target_v6(),
            binding.clone(),
            &selection,
        )
        .unwrap();

    assert!(Arc::ptr_eq(&first, &second));
    assert!(!Arc::ptr_eq(&first, &different_target));
    assert!(first.actor_count() > 0);
}

#[test]
fn resident_dns_forwarder_cache_evicts_oldest_entry() {
    let cache = test_resident_dns_forwarder_cache();
    let first = parse_dns_upstream(
        0,
        "first",
        &indexed_test_dns_upstream_link(0),
        test_fallback_resolver(),
        0,
    )
    .unwrap();
    let first_forwarder = cache.quic_forwarder(&first, 0).unwrap();
    for index in 1..=DNS_FORWARDER_CACHE_MAX_ENTRIES {
        let upstream = parse_dns_upstream(
            index as u8,
            &format!("dns{index}"),
            &indexed_test_dns_upstream_link(index),
            test_fallback_resolver(),
            0,
        )
        .unwrap();
        let _ = cache.quic_forwarder(&upstream, 0).unwrap();
    }

    let recreated = cache.quic_forwarder(&first, 0).unwrap();
    assert_eq!(cache.len(), DNS_FORWARDER_CACHE_MAX_ENTRIES);
    assert!(!Arc::ptr_eq(&first_forwarder, &recreated));
}

#[test]
fn resident_dns_doh_http_response_parser_restores_request_id() {
    let mut packed = a_response([203, 0, 113, 42]);
    packed[0] = 0;
    packed[1] = 0;
    let mut raw =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: ".to_vec();
    raw.extend_from_slice(packed.len().to_string().as_bytes());
    raw.extend_from_slice(b"\r\n\r\n");
    raw.extend_from_slice(&packed);

    let restored = parse_doh_http_response(QUERY, &raw).unwrap();
    assert_eq!(&restored[0..2], &[0x12, 0x34]);
    assert_eq!(&restored[2..], &packed[2..]);
}

#[test]
fn resident_dns_doh_http_response_parser_decodes_chunked_body() {
    let mut packed = a_response([203, 0, 113, 42]);
    packed[0] = 0;
    packed[1] = 0;
    let split = 9;
    let mut raw =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_vec();
    raw.extend_from_slice(format!("{split:x}\r\n").as_bytes());
    raw.extend_from_slice(&packed[..split]);
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(format!("{:x}\r\n", packed.len() - split).as_bytes());
    raw.extend_from_slice(&packed[split..]);
    raw.extend_from_slice(b"\r\n0\r\n\r\n");

    let restored = parse_doh_http_response(QUERY, &raw).unwrap();
    assert_eq!(&restored[0..2], &[0x12, 0x34]);
    assert_eq!(&restored[2..], &packed[2..]);
}
