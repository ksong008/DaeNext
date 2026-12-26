use super::*;

#[test]
fn udp_session_key_uses_dns_semantics_for_local_dns_destination() {
    let proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [1; 16],
        encryption: None,
    });
    let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000);
    let dns_dst = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53);
    let key = UdpSessionKey::new(&proxy, peer, dns_dst);
    let value = key.to_value();

    assert_eq!(value["packetSemantics"], UdpPacketSemantics::Dns.as_str());
    assert_eq!(value["originalDestination"], dns_dst.to_string());
    assert_eq!(
        value["sourceContract"]["wireIdentity"],
        "session-bound-fixed-target"
    );
    assert_eq!(
        value["sourceContract"]["multiTargetMode"],
        "rejected-not-admitted"
    );
    assert_eq!(
        value["sourceContract"]["compatibilityMode"],
        "strict-fixed-target"
    );
    assert_eq!(
        key.idle_timeout(RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX),
        RESIDENT_UDP_DNS_SESSION_IDLE_TIMEOUT
    );
}

#[test]
fn udp_session_key_accepts_precomputed_graph_identity_without_semantic_drift() {
    let proxy = test_udp_proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    });
    let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000);
    let original_dst = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 443);
    let identity = graph_identity_hash(&proxy);

    assert_eq!(
        UdpSessionKey::new(&proxy, peer, original_dst),
        UdpSessionKey::new_with_graph_identity_hash(&proxy, &identity, peer, original_dst,)
    );
}

#[test]
fn forced_dns_session_lanes_are_distinct_and_observable() {
    let proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [1; 16],
        encryption: None,
    });
    let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53000);
    let dns_dst = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53);
    let first = UdpSessionKey::with_dispatch_lane(&proxy, peer, dns_dst, 1);
    let second = UdpSessionKey::with_dispatch_lane(&proxy, peer, dns_dst, 2);
    let lane_zero = UdpSessionKey::with_dispatch_lane(&proxy, peer, dns_dst, 0);
    let unsharded = UdpSessionKey::new(&proxy, peer, dns_dst);

    assert_ne!(first, second);
    assert_ne!(lane_zero, unsharded);
    assert_eq!(lane_zero.to_value()["dispatchLane"], 0);
    assert_eq!(first.to_value()["dispatchLane"], 1);
    assert_eq!(first.to_value()["sessionIdentity"]["dispatchLane"], 1);
    assert_eq!(second.to_value()["dispatchLane"], 2);
    assert_ne!(
        first.to_value()["sessionHash"],
        second.to_value()["sessionHash"]
    );
}

#[test]
fn udp_session_key_separates_packet_semantics() {
    let peer = SocketAddr::new(Ipv4Addr::new(192, 0, 2, 10).into(), 53000);
    let original_dst = SocketAddr::new(Ipv4Addr::new(8, 8, 8, 8).into(), 443);
    let vless = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [1; 16],
        encryption: None,
    });
    let socks = test_udp_proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    });
    assert_ne!(
        UdpSessionKey::new(&vless, peer, original_dst),
        UdpSessionKey::new(&socks, peer, original_dst)
    );
    assert_eq!(
        UdpSessionKey::new(&vless, peer, original_dst)
            .idle_timeout(RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX),
        RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX
    );
}

#[test]
fn udp_session_key_emits_display_and_redacted_identity() {
    let peer_ip = Ipv4Addr::new(192, 0, 2, 10);
    let original_dst_ip = Ipv4Addr::new(192, 0, 2, 53);
    let peer = ipv4_mapped_socket_addr(peer_ip, 53000);
    let original_dst = ipv4_mapped_socket_addr(original_dst_ip, 443);
    let peer_display = ipv4_socket_display(peer_ip, 53000);
    let original_dst_display = ipv4_socket_display(original_dst_ip, 443);
    let proxy = test_udp_proxy(ResidentProxyProtocolPlan::VlessVisionTcpTls {
        key: [1; 16],
        encryption: None,
    });
    let key = UdpSessionKey::new(&proxy, peer, original_dst);
    let value = key.to_value();

    assert_eq!(value["schemaVersion"], 1);
    assert_eq!(value["manager"], "resident-udp-session-manager");
    assert_eq!(value["graphId"], "resident-graph:redacted");
    assert_eq!(value["graphLinkHash"], "sha256:redacted");
    assert_eq!(value["redactedLinkSource"], "source:<redacted>");
    assert_eq!(value["peer"], peer_display);
    assert_eq!(value["originalDestination"], original_dst_display);
    assert_eq!(value["sourceDisplay"], peer_display);
    assert_eq!(value["destinationDisplay"], original_dst_display);
    assert_eq!(value["packetSemantics"], "udp-over-stream");
    assert_eq!(
        value["sourceContract"]["fixedTargetValidation"],
        "required-before-payload-consumption-or-forwarding"
    );
    assert!(
        value["graphIdentityHash"]
            .as_str()
            .is_some_and(|hash| hash.starts_with("sha256:") && hash.len() > "sha256:".len())
    );
    assert!(
        value["sessionHash"]
            .as_str()
            .is_some_and(|hash| hash.starts_with("sha256:") && hash.len() > "sha256:".len())
    );
    assert_eq!(
        value["sessionIdentity"]["sessionHash"],
        value["sessionHash"]
    );
}

#[test]
fn udp_would_block_classifier_uses_typed_io_errors() {
    assert!(
        UdpOriginalDstRecvError::Io(io::Error::from(io::ErrorKind::WouldBlock)).is_would_block()
    );
    assert!(
        !UdpOriginalDstRecvError::Io(io::Error::from(io::ErrorKind::PermissionDenied))
            .is_would_block()
    );
}

#[test]
fn udp_identity_distinguishes_socket_policy_destination_and_dns_lane() {
    let proxy = test_udp_proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    });
    let peer = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 50001);
    let dst = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 53);
    let a = UdpSessionKey::new(&proxy, peer, dst).with_socket_mark(1);
    let b = a.clone().with_socket_mark(2);
    assert_eq!(a.to_value(), b.to_value());
    let lane = a.with_dispatch_lane_for_session(3);
    let other =
        UdpSessionKey::new(&proxy, peer, SocketAddr::new(dst.ip(), 443)).with_socket_mark(1);
    let keys = std::collections::HashSet::from([
        a.clone(),
        b.clone(),
        lane,
        b.with_dispatch_lane_for_session(3),
        a.with_dispatch_lane_for_session(4),
        other,
    ]);
    assert_eq!(keys.len(), 6);
}

#[test]
fn shared_session_table_keys_support_borrowed_lookup_and_lane_retirement() {
    let proxy = test_udp_proxy(ResidentProxyProtocolPlan::Socks5Tcp {
        username: String::new(),
        password: String::new(),
    });
    let peer = "127.0.0.1:53000".parse().unwrap();
    let dst = "192.0.2.1:53".parse().unwrap();
    let pinned = Arc::new(UdpSessionKey::new(&proxy, peer, dst));
    let mut sessions = HashMap::new();
    sessions.insert(Arc::clone(&pinned), 0);
    let lane = Arc::new(pinned.with_dispatch_lane_for_session(1));
    sessions.insert(Arc::clone(&lane), 1);
    assert_eq!(sessions.get(pinned.as_ref()), Some(&0));
    assert_eq!(Arc::strong_count(&pinned), 2);
    let reconstructed = UdpSessionKey::with_dispatch_lane(&proxy, peer, dst, 1);
    assert_eq!(sessions.remove(&reconstructed), Some(1));
    assert_eq!(Arc::strong_count(&lane), 1);
    assert_eq!(sessions.remove(pinned.as_ref()), Some(0));
    assert_eq!(Arc::strong_count(&pinned), 1);
}
