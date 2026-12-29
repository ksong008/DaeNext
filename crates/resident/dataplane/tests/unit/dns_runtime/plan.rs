use ::config::Config;

use super::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

const QUERY: &[u8] = &[
    0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x', b'a',
    b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
];
const TEST_DNS_UPSTREAM_HOST: &str = "resolver.fixture.invalid";
const TEST_UNMATCHED_DNS_HOST: &str = "unmatched-resolver.fixture.invalid";
const TEST_DNS_UPSTREAM_IPV4: &str = "192.0.2.53";
const TEST_DNS_UPSTREAM_IPV6: &str = "2001:db8::53";
static TEST_ASSET_COUNTER: AtomicUsize = AtomicUsize::new(0);

const DNS_PRESSURE_ENABLE_ENV: &str = "DAENEXT_DNS_PRESSURE_ENABLE";
const DNS_PRESSURE_BIND_IP_ENV: &str = "DAENEXT_DNS_PRESSURE_BIND_IP";
const DNS_PRESSURE_TOTAL_ENV: &str = "DAENEXT_DNS_PRESSURE_TOTAL";
const DNS_PRESSURE_CONCURRENCY_ENV: &str = "DAENEXT_DNS_PRESSURE_CONCURRENCY";
const DNS_PRESSURE_QNAME_PREFIX_ENV: &str = "DAENEXT_DNS_PRESSURE_QNAME_PREFIX";
const DNS_PRESSURE_QNAME_SUFFIX_ENV: &str = "DAENEXT_DNS_PRESSURE_QNAME_SUFFIX";
const DNS_PRESSURE_QTYPE_ENV: &str = "DAENEXT_DNS_PRESSURE_QTYPE";
const DNS_PRESSURE_UPSTREAM_TAG_ENV: &str = "DAENEXT_DNS_PRESSURE_UPSTREAM_TAG";
const DNS_PRESSURE_UPSTREAM_SCHEME_ENV: &str = "DAENEXT_DNS_PRESSURE_UPSTREAM_SCHEME";
const DNS_PRESSURE_RESPONSE_IP_ENV: &str = "DAENEXT_DNS_PRESSURE_RESPONSE_IP";
const DNS_PRESSURE_RESPONSE_TTL_ENV: &str = "DAENEXT_DNS_PRESSURE_RESPONSE_TTL";
const DNS_PRESSURE_DIRECT_SHARDS_ENV: &str = "DAENEXT_DNS_PRESSURE_DIRECT_SHARDS";
const DNS_PRESSURE_KEY_SPACE_ENV: &str = "DAENEXT_DNS_PRESSURE_KEY_SPACE";
const DNS_LIVE_PRESSURE_ENABLE_ENV: &str = "DAENEXT_DNS_LIVE_PRESSURE_ENABLE";
const DNS_LIVE_PRESSURE_TOTAL_ENV: &str = "DAENEXT_DNS_LIVE_PRESSURE_TOTAL";
const DNS_LIVE_PRESSURE_CONCURRENCY_ENV: &str = "DAENEXT_DNS_LIVE_PRESSURE_CONCURRENCY";
const DNS_LIVE_PRESSURE_QNAME_PREFIX_ENV: &str = "DAENEXT_DNS_LIVE_PRESSURE_QNAME_PREFIX";
const DNS_LIVE_PRESSURE_QNAME_SUFFIX_ENV: &str = "DAENEXT_DNS_LIVE_PRESSURE_QNAME_SUFFIX";
const DNS_LIVE_PRESSURE_QTYPE_ENV: &str = "DAENEXT_DNS_LIVE_PRESSURE_QTYPE";
const DNS_LIVE_PRESSURE_UPSTREAM_TAG_ENV: &str = "DAENEXT_DNS_LIVE_PRESSURE_UPSTREAM_TAG";
const DNS_LIVE_PRESSURE_UPSTREAM_LINK_ENV: &str = "DAENEXT_DNS_LIVE_PRESSURE_UPSTREAM_LINK";
const DNS_LIVE_PRESSURE_ORIGINAL_DST_ENV: &str = "DAENEXT_DNS_LIVE_PRESSURE_ORIGINAL_DST";
const DNS_LIVE_PRESSURE_PROXY_LINK_ENV: &str = "DAENEXT_DNS_LIVE_PRESSURE_PROXY_LINK";
const DNS_LIVE_PRESSURE_PROXY_NODE_TAG_ENV: &str = "DAENEXT_DNS_LIVE_PRESSURE_PROXY_NODE_TAG";
const DNS_LIVE_PRESSURE_PROXY_GROUP_ENV: &str = "DAENEXT_DNS_LIVE_PRESSURE_PROXY_GROUP";
const DNS_LIVE_PRESSURE_UPSTREAM_HOST_MATCH_ENV: &str =
    "DAENEXT_DNS_LIVE_PRESSURE_UPSTREAM_HOST_MATCH";

fn parse_config(input: &str) -> Config {
    let sections = ::config::parser::parse_config(input).unwrap();
    ::config::schema::build_config(&sections).unwrap()
}

fn local_dns_upstream_authority() -> &'static str {
    "localhost:53"
}

fn test_fallback_resolver() -> SocketAddr {
    "127.0.0.1:53".parse().unwrap()
}

fn test_dns_upstream_target_v4() -> SocketAddr {
    format!("{TEST_DNS_UPSTREAM_IPV4}:53").parse().unwrap()
}

fn test_dns_upstream_target_v6() -> SocketAddr {
    format!("[{TEST_DNS_UPSTREAM_IPV6}]:53").parse().unwrap()
}

fn test_asis_cache_key(request: &DnsPacketView<'_>) -> ResidentDnsResponseCacheKey {
    ResidentDnsResponseCacheKey::new(
        dns_cache_key_for_request(request).unwrap(),
        ResidentDnsResponseCacheScope::AsIs {
            original_dst: "127.0.0.1:53".parse().unwrap(),
        },
    )
}

fn test_scoped_cache_key(
    request: &DnsPacketView<'_>,
    scope: ResidentDnsResponseCacheScope,
) -> ResidentDnsResponseCacheKey {
    ResidentDnsResponseCacheKey::new(dns_cache_key_for_request(request).unwrap(), scope)
}

fn indexed_test_dns_upstream_link(index: usize) -> String {
    format!("quic://resolver-{index}.fixture.invalid")
}

fn test_geodata() -> ResidentGeodataStore {
    ResidentGeodataStore::new(Vec::<std::path::PathBuf>::new())
}

fn test_asset_root(name: &str) -> PathBuf {
    let sequence = TEST_ASSET_COUNTER.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "dae-resident-dns-{name}-{}-{sequence}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    root
}

fn write_asset(root: &Path, filename: &str, data: Vec<u8>) {
    fs::write(root.join(filename), data).unwrap();
}

#[test]
fn resident_dns_plan_admits_fallback_upstream_udp() {
    let input = r#"
        global { so_mark_from_dae: 1234 }
        routing {}
        dns {
          upstream {
            primary: 'udp://LOCAL_DNS_UPSTREAM'
          }
          routing {
            request {
              fallback: primary
            }
          }
        }
        "#
    .replace("LOCAL_DNS_UPSTREAM", local_dns_upstream_authority());
    let config = parse_config(&input);
    let geodata = test_geodata();
    let plan = build_resident_dns_plan(&config, &geodata).unwrap();
    match plan.request_default_action {
        ResidentDnsRequestAction::Upstream(ref upstream) => {
            assert_eq!(upstream.tag, "primary");
            assert_eq!(
                upstream.target.authority.as_ref(),
                local_dns_upstream_authority()
            );
            assert_eq!(upstream.target.literal_addr, None);
        }
        _ => panic!("expected upstream default action"),
    }
    assert_eq!(plan.mark, 1234);
}

#[test]
fn resident_dns_plan_defaults_zero_mark_to_control_plane_mark() {
    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://resolver.fixture.invalid:53'
          }
          routing {
            request {
              fallback: primary
            }
          }
        }
        "#;
    let config = parse_config(input);
    let geodata = test_geodata();
    let plan = build_resident_dns_plan(&config, &geodata).unwrap();
    let expected = effective_so_mark_from_dae(0);
    assert_eq!(plan.mark, expected);
    match plan.request_default_action {
        ResidentDnsRequestAction::Upstream(upstream) => {
            assert_eq!(upstream.target.resolver_mark, expected);
        }
        _ => panic!("expected upstream default action"),
    }
}

fn dns_upstream_routing_config(routing: &str) -> Config {
    dns_upstream_routing_config_with_group(
        routing,
        r#"
            filter: name(node_a)
            policy: fixed(0)
            "#,
    )
}

fn dns_upstream_routing_config_with_group(routing: &str, group_body: &str) -> Config {
    let input = r#"
        global {
          lan_interface: daerust0
          so_mark_from_dae: 1234
        }
        node {
          node_a: 'socks5://identity-1:credential-1@node-1.fixture.invalid:28001'
          node_b: 'socks5://identity-2:credential-2@node-2.fixture.invalid:28002'
        }
        group {
          proxy {
            __GROUP__
          }
        }
        routing {
          __ROUTING__
        }
        dns {
          upstream {
            overseas: 'tcp+udp://__DNS_UPSTREAM_HOST__:53'
          }
          routing {
            request {
              fallback: overseas
            }
          }
        }
        "#
    .replace("__ROUTING__", routing)
    .replace("__GROUP__", group_body)
    .replace("__DNS_UPSTREAM_HOST__", TEST_DNS_UPSTREAM_HOST);
    parse_config(&input)
}

fn dns_upstream_router_for_config(
    config: &Config,
) -> (
    ResidentDnsUpstreamRouter,
    ResidentDnsUpstream,
    SharedResidentProxyGroupMap,
) {
    let geodata = test_geodata();
    let runtime_plan = build_resident_dataplane_plan(config).unwrap();
    let dns_plan = build_resident_dns_plan(config, &geodata).unwrap();
    let matcher = build_resident_userspace_routing_matcher_with_geodata(config, &geodata).unwrap();
    let proxy_groups = share_resident_proxy_groups(runtime_plan.proxies.clone());
    let router = ResidentDnsUpstreamRouter::new(
        matcher,
        ResidentDnsProxyGroupSelector::shared(Arc::clone(&proxy_groups)),
        config.global.so_mark_from_dae,
        None,
    );
    let ResidentDnsRequestAction::Upstream(upstream) = dns_plan.request_default_action else {
        panic!("expected upstream default action");
    };
    (router, upstream, proxy_groups)
}

fn test_dns_plan_with_router(
    config: &Config,
    router: ResidentDnsUpstreamRouter,
) -> ResidentDnsPlan {
    ResidentDnsPlan::asis(config.global.so_mark_from_dae)
        .with_upstream_routing(Some(Arc::new(router)))
}

fn select_single_test_dns_upstream_target(
    config: &Config,
    router: ResidentDnsUpstreamRouter,
    upstream: &ResidentDnsUpstream,
    target: SocketAddr,
    l4proto: L4Proto,
) -> ResidentDnsUpstreamSelection {
    let plan = test_dns_plan_with_router(config, router);
    let (targets, failures) =
        transport::select_dns_upstream_targets(&plan, upstream, vec![target], l4proto).unwrap();
    assert!(failures.is_empty(), "{failures:?}");
    targets.into_iter().next().unwrap().selection
}

fn query_with_qtype(qtype: u16) -> Vec<u8> {
    let mut query = QUERY.to_vec();
    let offset = query.len() - 4;
    query[offset..offset + 2].copy_from_slice(&qtype.to_be_bytes());
    query
}

fn a_response(address: [u8; 4]) -> Vec<u8> {
    a_response_for_query(QUERY, address)
}

fn a_response_for_query(query: &[u8], address: [u8; 4]) -> Vec<u8> {
    let view = DnsPacketView::parse(query).unwrap();
    let mut response = Vec::new();
    response.extend_from_slice(&query[0..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..view.answer_offset()]);
    response.extend_from_slice(&0xc00c_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&60_u32.to_be_bytes());
    response.extend_from_slice(&4_u16.to_be_bytes());
    response.extend_from_slice(&address);
    response
}

fn dns_pressure_response_for_query(query: &[u8], response_ip: IpAddr, ttl: u32) -> Vec<u8> {
    let view = DnsPacketView::parse(query).unwrap();
    let qtype = view.questions().next().unwrap().qtype();
    let answer_data = match (qtype, response_ip) {
        (DNS_QTYPE_A, IpAddr::V4(ip)) => Some((DNS_QTYPE_A, ip.octets().to_vec())),
        (DNS_QTYPE_AAAA, IpAddr::V6(ip)) => Some((DNS_QTYPE_AAAA, ip.octets().to_vec())),
        _ => None,
    };
    let mut response = Vec::new();
    response.extend_from_slice(&query[0..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&(answer_data.is_some() as u16).to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..view.answer_offset()]);
    if let Some((answer_qtype, data)) = answer_data {
        response.extend_from_slice(&0xc00c_u16.to_be_bytes());
        response.extend_from_slice(&answer_qtype.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&(data.len() as u16).to_be_bytes());
        response.extend_from_slice(&data);
    }
    response
}

fn aaaa_response_for_query(query: &[u8]) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    response[6..8].copy_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 12]);
    response.extend_from_slice(&DNS_QTYPE_AAAA.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&60_u32.to_be_bytes());
    response.extend_from_slice(&16_u16.to_be_bytes());
    response.extend_from_slice(
        &"2001:db8::42"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    response
}

fn empty_response_for_query(query: &[u8]) -> Vec<u8> {
    let view = DnsPacketView::parse(query).unwrap();
    let mut response = Vec::new();
    response.extend_from_slice(&query[0..2]);
    response.extend_from_slice(&0x8180_u16.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..view.answer_offset()]);
    response
}

#[tokio::test]
async fn resident_dns_request_reject_removes_scoped_cached_responses() {
    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://127.0.0.1:53'
          }
          routing {
            request {
              qtype(a) -> reject
              fallback: primary
            }
          }
        }
        "#;
    let config = parse_config(input);
    let geodata = test_geodata();
    let plan = build_resident_dns_plan(&config, &geodata).unwrap();
    let request = DnsPacketView::parse(QUERY).unwrap();
    let response = a_response([203, 0, 113, 42]);
    let now = unix_now();
    let cache_plan = build_response_cache_plan_from_packet(now, &response, None)
        .unwrap()
        .unwrap();
    let base = cache_plan.key.clone();
    let asis = test_scoped_cache_key(
        &request,
        ResidentDnsResponseCacheScope::AsIs {
            original_dst: "192.0.2.1:53".parse().unwrap(),
        },
    );
    let upstream = test_scoped_cache_key(
        &request,
        ResidentDnsResponseCacheScope::Upstream {
            index: 0,
            scheme: ResidentDnsUpstreamScheme::Udp.as_str(),
            authority: "127.0.0.1:53".into(),
            path: "".into(),
        },
    );
    plan.cache
        .insert_response(now, asis.with_base(base.clone()), cache_plan.entry.clone())
        .unwrap();
    plan.cache
        .insert_response(now, upstream.with_base(base), cache_plan.entry)
        .unwrap();
    assert_eq!(plan.cache.entry_len(), 2);

    let rejected = handle_resident_dns_udp_async(&plan, "127.0.0.1:53".parse().unwrap(), QUERY)
        .await
        .unwrap();

    assert_eq!(plan.cache.entry_len(), 0);
    assert_eq!(&rejected[0..2], &QUERY[0..2]);
    assert_eq!(rejected[3] & 0x0f, 0);
}

#[tokio::test]
async fn resident_dns_ipversion_prefer_preserves_non_preferred_cached_response() {
    let mut plan = ResidentDnsPlan::asis(0);
    plan.ipversion_prefer = Some(DNS_QTYPE_A);
    let a_query = DnsPacketView::parse(QUERY).unwrap();
    let a_cache_key = test_asis_cache_key(&a_query);
    record_accepted_dns_response(&plan, &a_cache_key, &a_response([203, 0, 113, 42])).unwrap();
    let aaaa_query = query_with_qtype(DNS_QTYPE_AAAA);
    let aaaa_request = DnsPacketView::parse(&aaaa_query).unwrap();
    let aaaa_cache_key = test_asis_cache_key(&aaaa_request);
    record_accepted_dns_response(
        &plan,
        &aaaa_cache_key,
        &aaaa_response_for_query(&aaaa_query),
    )
    .unwrap();
    assert_eq!(plan.cache.entry_len(), 2);

    let response =
        handle_resident_dns_udp_async(&plan, "127.0.0.1:53".parse().unwrap(), &aaaa_query)
            .await
            .unwrap();

    assert_eq!(&response[0..2], &[0x12, 0x34]);
    assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 0);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 1);
    let response_view = DnsPacketView::parse(&response).unwrap();
    assert_eq!(
        response_view.questions().next().unwrap().qtype(),
        DNS_QTYPE_AAAA
    );
    assert_eq!(
        response_view.answers().next().unwrap().unwrap().ip(),
        Some("2001:db8::42".parse().unwrap())
    );
}

#[tokio::test]
async fn resident_dns_ipversion_prefer_forwards_opposite_family_without_synthesis() {
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let upstream_addr = socket.local_addr().unwrap();
    let received = Arc::new(AtomicUsize::new(0));
    let server_received = Arc::clone(&received);
    let seen_qtypes = Arc::new(Mutex::new(Vec::new()));
    let server_qtypes = Arc::clone(&seen_qtypes);
    let query = query_with_qtype(DNS_QTYPE_AAAA);
    let expected_queries = 1;
    let server = tokio::spawn(async move {
        let mut buf = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
        loop {
            let timeout = if server_received.load(Ordering::Relaxed) == 0 {
                RESIDENT_UDP_RESPONSE_TIMEOUT
            } else {
                Duration::from_millis(20)
            };
            let Ok(Ok((read, peer))) = time::timeout(timeout, socket.recv_from(&mut buf)).await
            else {
                break;
            };
            server_received.fetch_add(1, Ordering::Relaxed);
            let request = DnsPacketView::parse(&buf[..read]).unwrap();
            server_qtypes
                .lock()
                .unwrap()
                .push(request.questions().next().unwrap().qtype());
            let response = empty_response_for_query(&buf[..read]);
            socket.send_to(&response, peer).await.unwrap();
        }
    });

    let mut plan = ResidentDnsPlan::asis(0);
    plan.ipversion_prefer = Some(DNS_QTYPE_A);
    let response = handle_resident_dns_udp_async(&plan, upstream_addr, &query)
        .await
        .unwrap();
    assert_eq!(&response[0..2], &query[0..2]);
    server.await.unwrap();

    assert_eq!(received.load(Ordering::Relaxed), expected_queries);
    assert_eq!(seen_qtypes.lock().unwrap().as_slice(), &[DNS_QTYPE_AAAA]);
}

#[test]
fn resident_dns_plan_rejects_unsupported_request_function() {
    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://LOCAL_DNS_UPSTREAM'
          }
          routing {
            request {
              ip(geoip:private) -> primary
              fallback: primary
            }
          }
        }
        "#
    .replace("LOCAL_DNS_UPSTREAM", local_dns_upstream_authority());
    let config = parse_config(&input);
    let geodata = test_geodata();
    let err = build_resident_dns_plan(&config, &geodata).unwrap_err();
    assert!(err.contains("unsupported dns.routing.request function: ip"));
}

#[test]
fn resident_dns_plan_rejects_unknown_qtype_name() {
    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            primary: 'udp://LOCAL_DNS_UPSTREAM'
          }
          routing {
            request {
              qtype(not_a_type) -> primary
              fallback: primary
            }
          }
        }
        "#
    .replace("LOCAL_DNS_UPSTREAM", local_dns_upstream_authority());
    let config = parse_config(&input);
    let geodata = test_geodata();
    let err = build_resident_dns_plan(&config, &geodata).unwrap_err();
    assert!(err.contains("unknown DNS qtype: not_a_type"));
}

#[test]
fn resident_dns_reject_response_preserves_question_and_request_id() {
    let view = DnsPacketView::parse(QUERY).unwrap();
    let response = build_reject_response(QUERY, &view).unwrap();
    assert_eq!(&response[0..2], &[0x12, 0x34]);
    assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 0);
    assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    assert_eq!(&response[12..], &QUERY[12..]);
}

#[test]
fn resident_dns_response_validation_matches_id_and_question() {
    let request = DnsPacketView::parse(QUERY).unwrap();
    let response = a_response([203, 0, 113, 42]);
    validate_dns_response_for_request(&request, &response, true).unwrap();

    let mut id_mismatch = response.clone();
    id_mismatch[0] = 0xab;
    id_mismatch[1] = 0xcd;
    assert!(
        validate_dns_response_for_request(&request, &id_mismatch, true)
            .unwrap_err()
            .contains("IdMismatch")
    );
    validate_dns_response_for_request(&request, &id_mismatch, false).unwrap();

    let mut qname_mismatch = response;
    qname_mismatch[13] = b'x';
    assert!(
        validate_dns_response_for_request(&request, &qname_mismatch, false)
            .unwrap_err()
            .contains("QuestionMismatch")
    );
}

#[tokio::test]
async fn resident_dns_local_listener_rejects_asis() {
    let plan = ResidentDnsPlan::asis(0);
    let err =
        handle_resident_dns_local_trace_async(&plan, "127.0.0.1:8053".parse().unwrap(), QUERY)
            .await
            .unwrap_err();
    assert!(err.contains("cannot use \"asis\" for locally bound dns listener"));
}

#[tokio::test]
async fn resident_dns_local_trace_records_request_reject_path() {
    let input = r#"
        global {}
        routing {}
        dns {
          routing {
            request {
              fallback: reject
            }
          }
        }
        "#;
    let config = parse_config(input);
    let geodata = test_geodata();
    let plan = build_resident_dns_plan(&config, &geodata).unwrap();
    let result =
        handle_resident_dns_local_trace_async(&plan, "127.0.0.1:8053".parse().unwrap(), QUERY)
            .await
            .unwrap();
    let request = DnsPacketView::parse(QUERY).unwrap();
    let question = request.questions().next().unwrap();
    let request_action = select_request_action(&plan, &request).unwrap();

    assert_eq!(
        result.trace.qname,
        question.qname_to_canonical_string().unwrap()
    );
    assert_eq!(result.trace.qtype, question.qtype());
    assert_eq!(result.trace.qclass, question.qclass());
    assert_eq!(result.trace.cache, DNS_TRACE_CACHE_BYPASS);
    assert_eq!(
        result.trace.request_routing,
        dns_request_action_name(&request_action)
    );
    assert_eq!(result.trace.response_routing, DNS_TRACE_ROUTING_REJECT);
    assert_eq!(result.trace.upstream, None);
    assert!(result.trace.upstream_chain.is_empty());
    assert_eq!(result.trace.fallback, plan.request_matcher.is_none());
    assert_eq!(result.trace.rcode, dns_response_rcode(&result.response));
    assert_eq!(result.trace.reason, DNS_TRACE_REASON_REQUEST_REJECTED);
    assert_eq!(&result.response[0..2], &request.id().to_be_bytes());
}

#[path = "plan/forwarders.rs"]
mod forwarders;
#[path = "plan/geodata.rs"]
mod geodata;
#[path = "plan/pressure.rs"]
mod pressure;
#[path = "plan/routing.rs"]
mod routing;
#[path = "plan/rules.rs"]
mod rules;
#[path = "plan/selection.rs"]
mod selection;
#[path = "plan/tcp_udp.rs"]
mod tcp_udp;

#[path = "plan/proxy_doh.rs"]
mod proxy_doh;

#[path = "plan/quic_ecs.rs"]
mod quic_ecs;
