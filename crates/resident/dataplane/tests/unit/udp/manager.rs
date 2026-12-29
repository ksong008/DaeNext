use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ::protocols::NetworkType;

use crate::ResidentUdpPayloadAdmission;
use crate::plan::{RESIDENT_CONTROL_PLANE_SO_MARK, ResidentXhttpSettingsPlan};
use ::lifecycle::ResidentDataplaneMetrics;

use super::sniff::{UDP_PACKET_SNIFFER_MAX_ENTRIES, UDP_PACKET_SNIFFER_REQUIRED_RESERVE};
use super::*;

impl UdpGenerationServices {
    pub(crate) fn for_generation_test(
        plan: &crate::plan::ResidentDataplanePlan,
        groups: SharedResidentProxyGroupMap,
        matcher: RoutingMatcher,
        runtime_config: ResidentUdpRuntimeConfig,
    ) -> Self {
        Self {
            router: Arc::new(
                ResidentUdpRouter::from_parts(
                    groups,
                    plan.default_outbound.unwrap(),
                    1,
                    None,
                    matcher,
                    plan.tcp_dial_mode,
                    0,
                )
                .unwrap(),
            ),
            runtime_config,
            hysteria2_owner_registry: None,
            tuic_owner_registry: None,
            juicity_owner_registry: None,
            anytls_owner_registry: None,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_new_work_reselects_between_batch_packets_and_rejects_stopped_active() {
    let mut fixture = crate::generation_tests::Fixture::new();
    let first = admit_new_udp_generation(&fixture.coordinator).unwrap();
    let (published, ready) = tokio::sync::oneshot::channel();
    let second = fixture.next();
    let expected = second.id;
    let coordinator = fixture.coordinator.clone();
    let publisher = tokio::spawn(async move {
        coordinator.publish(second.token(), second);
        published.send(()).unwrap();
    });
    ready.await.unwrap();
    // This is the same per-packet reservation used by the manager; retaining
    // the first packet's Arc does not grant subsequent keys its generation.
    let next = admit_new_udp_generation(&fixture.coordinator).unwrap();
    assert_ne!(first.id, expected);
    assert_eq!(next.id, expected);
    first.drain_control.close_admission();
    assert_eq!(
        admit_new_udp_generation(&fixture.coordinator).unwrap().id,
        expected
    );
    next.request_stop();
    assert!(admit_new_udp_generation(&fixture.coordinator).is_none());
    assert!(
        next.physical.metrics.snapshot()["udpGenerationSnapshotReselected"]
            .as_u64()
            .unwrap()
            >= 2
    );
    publisher.await.unwrap();
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
}

#[test]
fn pinned_udp_route_stays_within_its_inline_storage_budget() {
    // Pinned routes share the immutable session key with queued messages.
    assert!(std::mem::size_of::<ResidentUdpPinnedRoute>() < std::mem::size_of::<UdpSessionKey>());
}

#[test]
fn udp_session_manager_uses_the_generation_data_plane_executor() {
    let source = include_str!("../../../src/udp/manager.rs");
    assert!(source.contains("process-owned-shared-multi-thread"));
    assert!(!source.contains("thread_name(\"udp-session\")"));
}

#[test]
fn udp_generation_runtime_keeps_a_drain_control_instead_of_the_heavy_generation() {
    let source = include_str!("../../../src/udp/manager.rs");
    assert!(source.contains("generation_id: u64"));
    assert!(source.contains("drain_control: Arc<ResidentGenerationDrainControl>"));
    assert!(source.contains("router: Option<Arc<ResidentUdpRouter>>"));
    assert!(source.contains("dns: Option<ResidentDnsFastPathHandle>"));
    let registry = include_str!("../../../src/udp/manager/registry.rs");
    assert!(registry.contains("dns_runtime: Option<ResidentUdpDnsRuntime>"));
    assert!(!registry.contains("generation: Arc<ResidentDataplaneGeneration>"));
    assert!(!source.contains("plan: UdpGenerationServices"));
    assert!(!source.contains("generation: Arc<ResidentDataplaneGeneration>"));
}

#[test]
fn per_generation_cleanup_does_not_fail_on_shared_payload_owned_elsewhere() {
    let payload_admission = ResidentUdpPayloadAdmission::new(1, 1024);
    let retained_by_another_generation = payload_admission.try_acquire(262).unwrap();
    assert_eq!(payload_admission.current(), 262);
    assert!(CleanupCounts::default().mode().safe());
    drop(retained_by_another_generation);
    assert_eq!(payload_admission.current(), 0);
}

#[test]
fn final_udp_manager_cleanup_rejects_real_owner_failures() {
    for active in [false, true] {
        for failed in [false, true] {
            let mut counts = CleanupCounts::default();
            if failed {
                counts.record(CleanupMode::Incomplete);
            }
            let mode = CleanupMode::from_results(!active, false, false).max(counts.mode());
            assert_eq!(mode.safe(), !active && !failed);
        }
    }
}

#[test]
fn forced_generation_cleanup_stays_safe_without_being_reported_graceful() {
    let mut counts = CleanupCounts::default();
    for mode in [
        CleanupMode::Graceful,
        CleanupMode::Degraded,
        CleanupMode::Forced,
    ] {
        counts.record(mode);
    }
    assert!(counts.mode().safe());
    assert!(!counts.mode().graceful());
    assert_eq!(counts.mode(), CleanupMode::Forced);
    counts.record(CleanupMode::Incomplete);
    assert!(!counts.mode().safe());
    assert_eq!(
        (
            counts.count,
            counts.forced,
            counts.degraded,
            counts.failures
        ),
        (4, 1, 1, 1)
    );
}

#[test]
fn resolver_outcome_rejects_unknown_combinations_and_ignores_diagnostics() {
    for invalid in [
        json!({}),
        json!({"status":"pass","completionMode":"unknown","directUdpActors":{"status":"pass"}}),
        json!({"status":"pass","directUdpActors":{"status":"pass","safetyStatus":"fail"}}),
        json!({"status":"pass","completionMode":"graceful","graceful":false}),
        json!({"status":"pass","completionMode":"incomplete"}),
        json!({"status":"pass","completionMode":"unknown"}),
        json!({"status":"pass","completionMode":false}),
    ] {
        assert!(!forwarder_mode(&invalid).safe());
    }
    assert_eq!(
        forwarder_mode(&json!({"status":"pass","extra":{"graceful":false}})),
        CleanupMode::Graceful
    );
    assert_eq!(
        forwarder_mode(
            &json!({"status":"pass","directUdpActors":{"status":"pass","completionMode":"forced-bounded"}})
        ),
        CleanupMode::Forced
    );
}

// Two QUIC v1 Initial packets carrying CRYPTO offsets 0 and 20 for www.example.com.
const SNI_INITIAL_FIRST: &[u8] = &[
    0xce, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x41, 0x75, 0x46, 0xb4, 0x05, 0xdb, 0x9a, 0x7c, 0xe0, 0x24, 0xc0,
    0xb7, 0x5e, 0x84, 0xd7, 0x99, 0x66, 0xd2, 0x33, 0x01, 0x01, 0xef, 0xba, 0x41, 0x06, 0x1b, 0xb1,
    0x76, 0xbf, 0x6e, 0x9a, 0x26, 0x00, 0xb4, 0x0c, 0x75, 0xe4, 0x6e, 0x44, 0x0b, 0x77, 0x59, 0x7c,
    0x17, 0x27, 0xfb, 0x11, 0xf6, 0xe4, 0x75, 0x99, 0x12, 0xd9, 0xfd, 0xe1, 0x26, 0x28, 0xc8, 0x23,
    0x1f, 0x70, 0xdb, 0x72, 0xf5, 0x67, 0xd6,
];
const SNI_INITIAL_SECOND: &[u8] = &[
    0xce, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x47, 0x07, 0x6c, 0x2e, 0x98, 0xad, 0x16, 0x96, 0xd3, 0xdf, 0xf0,
    0xcc, 0x8d, 0xb5, 0x23, 0x6d, 0xf7, 0x34, 0x72, 0x76, 0x9b, 0x9a, 0xb2, 0xf7, 0x60, 0x0a, 0x97,
    0xe1, 0x25, 0x55, 0xe5, 0x46, 0x04, 0xf2, 0x39, 0xcf, 0xc4, 0xe9, 0x4f, 0x54, 0xb8, 0xf0, 0xf6,
    0x4a, 0x0a, 0x51, 0x29, 0xee, 0x95, 0x37, 0x75, 0x6c, 0xe8, 0xaa, 0xfd, 0xb1, 0x0b, 0xb0, 0x0e,
    0xe3, 0xf1, 0xf4, 0x5e, 0x06, 0xca, 0xc9, 0x2b, 0x2c, 0x67, 0x5a, 0x2e, 0xab,
];

const SNI_INITIAL_FIRST_RETRANSMIT: &[u8] = &[
    0xce, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x41, 0xfa, 0xd1, 0xb1, 0x9d, 0x7d, 0xd6, 0x68, 0xdc, 0x56, 0xec,
    0x03, 0x28, 0xab, 0x5a, 0x64, 0x3c, 0xa3, 0xf0, 0x12, 0xf0, 0x6d, 0x9d, 0xfa, 0xc4, 0xc2, 0xf1,
    0x67, 0xb3, 0xc8, 0xb2, 0x26, 0x7f, 0x05, 0x23, 0x33, 0x7e, 0xd8, 0x93, 0x5a, 0x2b, 0xf0, 0xbb,
    0xd5, 0x1c, 0x26, 0x0a, 0xd7, 0xc7, 0x1e, 0x1c, 0x8f, 0x35, 0x1a, 0xc7, 0x5b, 0x11, 0x05, 0x1f,
    0xc4, 0xbc, 0xf8, 0x8a, 0x1a, 0x02, 0xb9,
];

const INITIAL_WITHOUT_CRYPTO: &[u8] = &[
    0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x41, 0x52, 0x41, 0xb4, 0x11, 0xda, 0x9a, 0x7c, 0xa3, 0x27, 0xc3,
    0xa6, 0x4f, 0x95, 0xc6, 0x88, 0x77, 0xc3, 0x22, 0x10, 0x10, 0xfe, 0xab, 0x50, 0x17, 0x1b, 0xb1,
    0x76, 0xbf, 0x6e, 0x9a, 0x26, 0x00, 0xb4, 0x0c, 0x75, 0xe4, 0x6e, 0x44, 0x0b, 0x77, 0x59, 0x7c,
    0x17, 0x27, 0xfb, 0x11, 0xf6, 0xe4, 0x75, 0xd3, 0x17, 0xc7, 0x0d, 0xda, 0x08, 0x7c, 0x26, 0x59,
    0x65, 0x22, 0x6e, 0xb7, 0x02, 0x51, 0x2c,
];

const NO_SNI_INITIAL_FULL: &[u8] = &[
    0xc5, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x47, 0xe7, 0x46, 0xb4, 0x22, 0xdb, 0x9a, 0x7c, 0x8c, 0x24, 0xc0,
    0xb7, 0x5e, 0x84, 0xd7, 0x99, 0x66, 0xd2, 0x33, 0x01, 0x01, 0xef, 0xba, 0x41, 0x06, 0x0a, 0xa0,
    0x67, 0xae, 0x7f, 0x8b, 0x37, 0x11, 0xa5, 0x1d, 0x64, 0xf5, 0x7f, 0x55, 0x1a, 0x66, 0x48, 0x6d,
    0x17, 0x27, 0xf9, 0x02, 0xf7, 0xe5, 0x75, 0xe9, 0x06, 0x68, 0xc2, 0x31, 0xe3, 0x39, 0xbc, 0x5c,
    0x28, 0x29, 0xdb, 0x9e, 0x04, 0x50, 0xff, 0xb2, 0x6f, 0x75, 0x4f, 0x2e, 0x55,
];

const NO_SNI_INITIAL_FIRST: &[u8] = &[
    0xc5, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x41, 0xe7, 0x46, 0xb4, 0x05, 0xdb, 0x9a, 0x7c, 0x8c, 0x24, 0xc0,
    0xb7, 0x5e, 0x84, 0xd7, 0x99, 0x66, 0xd2, 0x33, 0x01, 0x01, 0xef, 0xba, 0x41, 0x06, 0x1b, 0xb1,
    0x76, 0xbf, 0x6e, 0x9a, 0x26, 0x00, 0xb4, 0x0c, 0x75, 0xe4, 0x6e, 0x44, 0x0b, 0x77, 0x59, 0x7c,
    0x17, 0x27, 0xfb, 0x11, 0xf6, 0xe4, 0x75, 0x34, 0x14, 0x18, 0xaf, 0x83, 0xc6, 0x58, 0xcc, 0x26,
    0xec, 0xdd, 0x46, 0xec, 0x14, 0x4d, 0xa3,
];

const NO_SNI_INITIAL_SECOND: &[u8] = &[
    0xce, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x04, 0x12,
    0x34, 0x56, 0x78, 0x00, 0x40, 0x41, 0x07, 0x6c, 0x2e, 0xb4, 0xad, 0x16, 0x96, 0xd3, 0xdf, 0xf0,
    0xcc, 0x8d, 0xb5, 0x23, 0x6d, 0xf7, 0x34, 0x72, 0x76, 0x9b, 0x9a, 0xb2, 0xf7, 0x60, 0x0a, 0x97,
    0xe1, 0x25, 0x55, 0xe5, 0x5a, 0x04, 0xe7, 0x39, 0xdb, 0xc4, 0xfb, 0x4f, 0x54, 0xb7, 0x87, 0x81,
    0x3d, 0x24, 0x34, 0x51, 0x8f, 0xf8, 0x47, 0xc7, 0xed, 0xe2, 0xb8, 0x50, 0x8e, 0x2c, 0x87, 0x98,
    0xef, 0x70, 0x8e, 0x21, 0x0f, 0x00, 0x0c,
];

fn sniff_test_packet(payload: &[u8]) -> UdpOriginalDstPacket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .send_to(payload, socket.local_addr().unwrap())
        .unwrap();
    let mut packet = datapath::udp_io::recv_udp_with_original_dst(&socket, payload.len()).unwrap();
    packet.peer = "192.0.2.10:53100".parse().unwrap();
    packet.original_dst = Some("203.0.113.10:443".parse().unwrap());
    packet
}

fn ipv4_mapped_socket_addr(addr: Ipv4Addr, port: u16) -> SocketAddr {
    let mut octets = [0_u8; 16];
    octets[10] = 0xff;
    octets[11] = 0xff;
    octets[12..16].copy_from_slice(&addr.octets());
    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)
}

fn ipv4_socket_display(addr: Ipv4Addr, port: u16) -> String {
    SocketAddr::new(IpAddr::V4(addr), port).to_string()
}

fn test_udp_router() -> ResidentUdpRouter {
    test_udp_router_with_matcher(fallback_matcher("user:2", 0), TcpDialMode::Ip)
}

fn test_udp_router_with_matcher(
    routing_matcher: RoutingMatcher,
    dial_mode: TcpDialMode,
) -> ResidentUdpRouter {
    test_udp_router_with_matcher_and_so_mark(routing_matcher, dial_mode, 0)
}

fn test_udp_router_with_matcher_and_so_mark(
    routing_matcher: RoutingMatcher,
    dial_mode: TcpDialMode,
    so_mark_from_dae: u32,
) -> ResidentUdpRouter {
    let mut groups = BTreeMap::new();
    groups.insert(
        2,
        ResidentProxyGroupPlan::fixed_single_for_test(test_udp_proxy_with_group("proxy", 0)),
    );
    groups.insert(
        3,
        ResidentProxyGroupPlan::fixed_single_for_test(test_udp_proxy_with_group("sg", 0x2222)),
    );
    ResidentUdpRouter::from_parts(
        share_resident_proxy_groups(groups),
        2,
        1,
        None,
        routing_matcher,
        dial_mode,
        so_mark_from_dae,
    )
    .unwrap()
}

fn test_udp_router_with_udp_family_latency_group() -> ResidentUdpRouter {
    let sections = ::config::parser::parse_config(
        r#"
            global {
            lan_interface: daerust0
            }
            node {
            node_a: 'socks5://127.0.0.1:1080'
            node_b: 'socks5://127.0.0.2:1080'
            }
            group {
            proxy {
                filter: name(node_a, node_b)
                policy: min
            }
            }
            routing {
            fallback: proxy
            }
            "#,
    )
    .unwrap();
    let config = ::config::schema::build_config(&sections).unwrap();
    let plan = super::super::super::plan::build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    group
        .record_check_result("node_a", NetworkType::DNS_UDP4, Some(20), 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::DNS_UDP4, Some(200), 2)
        .unwrap();
    group
        .record_check_result("node_a", NetworkType::DNS_UDP6, Some(300), 3)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::DNS_UDP6, Some(50), 4)
        .unwrap();
    ResidentUdpRouter::from_parts(
        share_resident_proxy_groups(plan.proxies.clone()),
        plan.default_outbound.unwrap(),
        1,
        None,
        fallback_matcher("direct", 0),
        TcpDialMode::Ip,
        0,
    )
    .unwrap()
}

fn test_udp_router_with_data_udp_health_group() -> ResidentUdpRouter {
    let sections = ::config::parser::parse_config(
        r#"
            global {
            lan_interface: daerust0
            }
            node {
            node_a: 'socks5://127.0.0.1:1080'
            node_b: 'socks5://127.0.0.2:1080'
            }
            group {
            proxy {
                filter: name(node_a, node_b)
                policy: min
            }
            }
            routing {
            fallback: proxy
            }
            "#,
    )
    .unwrap();
    let config = ::config::schema::build_config(&sections).unwrap();
    let plan = super::super::super::plan::build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    group
        .record_check_result("node_a", NetworkType::DNS_UDP4, Some(20), 1)
        .unwrap();
    group
        .data_udp_availability_handle("node_b")
        .unwrap()
        .record(NetworkType::DATA_UDP4, 2);
    ResidentUdpRouter::from_parts(
        share_resident_proxy_groups(plan.proxies.clone()),
        plan.default_outbound.unwrap(),
        1,
        None,
        fallback_matcher("direct", 0),
        TcpDialMode::Ip,
        0,
    )
    .unwrap()
}

fn fallback_matcher(outbound: &str, mark: u32) -> RoutingMatcher {
    RoutingMatcher::from_fixture_value(&json!({
        "matches": [
            {
                "type": "fallback",
                "outbound": outbound,
                "mark": mark
            }
        ],
        "domain_sets": [],
        "lpm_sets": []
    }))
    .unwrap()
}

fn domain_matcher(domain: &str, outbound: &str, mark: u32) -> RoutingMatcher {
    RoutingMatcher::from_fixture_value(&json!({
        "matches": [
            {
                "type": "domain_set",
                "outbound": outbound,
                "mark": mark
            },
            {
                "type": "fallback",
                "outbound": "user:2",
                "mark": 0
            }
        ],
        "domain_sets": [
            {
                "bit": 0,
                "key": "full",
                "patterns": [domain]
            }
        ],
        "lpm_sets": []
    }))
    .unwrap()
}

fn route_result(outbound: u8, mark: u32) -> BpfRoutingResult {
    route_result_must(outbound, mark, 0)
}

fn route_result_must(outbound: u8, mark: u32, must: u8) -> BpfRoutingResult {
    BpfRoutingResult {
        outbound,
        mark,
        must,
        ..Default::default()
    }
}

fn selected_proxy_group_name(selection: ResidentUdpSelection) -> String {
    match selection {
        ResidentUdpSelection::Proxy(selection) => selection.proxy.group_name.clone(),
        ResidentUdpSelection::Block(_) => panic!("expected proxy route"),
        ResidentUdpSelection::Direct(_) => panic!("expected proxy route"),
        ResidentUdpSelection::ResidentDns => panic!("expected proxy route"),
    }
}

fn selected_proxy_node_tag(selection: ResidentUdpSelection) -> String {
    match selection {
        ResidentUdpSelection::Proxy(selection) => selection.proxy.node_tag.clone(),
        ResidentUdpSelection::Block(_) => panic!("expected proxy route"),
        ResidentUdpSelection::Direct(_) => panic!("expected proxy route"),
        ResidentUdpSelection::ResidentDns => panic!("expected proxy route"),
    }
}

fn select_udp_route_err(
    router: &ResidentUdpRouter,
    original_dst: SocketAddr,
    result: BpfRoutingResult,
) -> String {
    match router.select_from_routing_result(original_dst, result) {
        Ok(_) => panic!("expected resident UDP route selection to fail"),
        Err(err) => err,
    }
}

fn test_udp_proxy_with_group(group_name: &str, mark: u32) -> ResidentProxyPlan {
    let mut proxy = test_udp_proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    });
    proxy.group_name = group_name.to_owned();
    proxy.node_tag = group_name.to_owned();
    proxy.mark = mark;
    proxy
}

fn test_udp_proxy(handler: ResidentProxyProtocolPlan) -> ResidentProxyPlan {
    let mut proxy = ResidentProxyPlan {
        node_dns: None,
        graph_id: "resident-graph:redacted".to_owned(),
        graph_link_hash: "sha256:redacted".to_owned(),
        redacted_link_source: "source:<redacted>".to_owned(),
        protocol: "redacted",
        group_name: "proxy".to_owned(),
        group_policy: "fixed".to_owned(),
        node_tag: "redacted".to_owned(),
        server_host: String::new(),
        server_port: 0,
        server_name: String::new(),
        alpn: Vec::new(),
        flow: String::new(),
        net: "tcp".to_owned(),
        stream_host: String::new(),
        stream_path: String::new(),
        grpc_mode: GrpcMode::Gun,
        xhttp_download: None,
        xhttp_mode: ResidentXhttpMode::PacketUp,
        xhttp_settings: ResidentXhttpSettingsPlan::official_default(),
        xhttp_xmux: None,
        vless_mux: None,
        vless_hysteria: None,
        tls: String::new(),
        allow_insecure: false,
        tcp_tls_trust: None,
        tls_fragment: None,
        utls_fingerprint: None,
        ech: None,
        reality: None,
        handler,
        execution: None,
        chain_parent: None,
        mark: 0,
        mptcp: false,
    };
    proxy.materialize_execution();
    proxy
}

impl ResidentUdpGenerationRuntime {
    // Feed an already admitted packet through the same hit and recheck paths
    // as the socket loop, without creating a second generation coordinator.
    fn handle_packet(
        &mut self,
        packet: UdpOriginalDstPacket,
        now: Instant,
        active: u64,
        pins: &mut UdpGenerationPins,
        file: &Path,
        lock: &Arc<Mutex<()>>,
    ) {
        let key = packet.original_dst.map(|original_dst| UdpGenerationPinKey {
            peer: packet.peer,
            original_dst,
        });
        let (packet, requires_sni) = match key
            .and_then(|k| pins.get_mut(&k))
            .filter(|p| p.generation == self.generation_id && p.expires_at > now)
        {
            Some(mut pin) => {
                match self.dispatch_pinned(packet, now, active, &mut pin, file, lock) {
                    None => return,
                    Some(recheck) => recheck,
                }
            }
            None => (packet, false),
        };
        self.bind_packet(requires_sni, packet, now, active, pins, file, lock);
    }
}

#[path = "manager/pin_lifecycle.rs"]
mod pins;
#[path = "manager/routing.rs"]
mod routing;
#[path = "manager/session_keys.rs"]
mod session_keys;
#[path = "manager/sniff_expiry.rs"]
mod sniff_expiry;
#[path = "manager/sniffing.rs"]
mod sniffing;

fn retained_udp_resources_for_generation(
    pins: &HashMap<UdpGenerationPinKey, UdpGenerationPin>,
    generation: u64,
) -> ResidentUdpRetainedResources {
    let mut retained = ResidentUdpRetainedResources::default();
    for pin in pins.values().filter(|pin| pin.generation == generation) {
        retained.include(pin);
    }
    retained
}

#[tokio::test]
async fn detached_udp_owner_drops_control_before_cleanup_is_polled() {
    let mut fixture = crate::generation_tests::Fixture::new();
    let generation = fixture.next();
    let registry = GenerationRegistry::new(
        fixture.coordinator.clone(),
        fixture.owner.event_file(),
        fixture.owner.event_lock(),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(ResidentUdpSessionAdmission::new(None)),
        Arc::default(),
    );
    let control = &generation.drain_control;
    let count = Arc::strong_count(control);
    registry.prepare(&generation);
    let mut owners = registry.take_all();
    let owner = owners.remove(&generation.id.get()).unwrap();
    assert_eq!(Arc::strong_count(control), count + 1);
    let drain = owner.shutdown();
    assert_eq!(Arc::strong_count(control), count);
    assert!(!control.udp_router_is_retained());
    assert!(!control.udp_dns_runtime_is_retained());
    assert_eq!(drain.await.into_report()["status"], "pass");
    assert_eq!(fixture.owner.shutdown()["status"], "pass");
}
