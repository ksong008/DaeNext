use super::*;

#[test]
fn resident_dns_parallel_resources_scale_monotonically_and_report_the_contract() {
    let low = ResidentDnsResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory);
    let balanced =
        ResidentDnsResourceProfile::from_runtime_profile(ResidentRuntimeProfile::Balanced);
    let high =
        ResidentDnsResourceProfile::from_runtime_profile(ResidentRuntimeProfile::HighPerformance);

    assert!(low.flight_entry_limit() < balanced.flight_entry_limit());
    assert!(balanced.flight_entry_limit() < high.flight_entry_limit());
    assert_eq!(low.dns_cache_entry_limit(), 8_192);
    assert_eq!(balanced.dns_cache_entry_limit(), 16_384);
    assert_eq!(high.dns_cache_entry_limit(), 65_536);
    assert_eq!(low.dns_routing_cache_entry_limit(), 1_024);
    assert_eq!(balanced.dns_routing_cache_entry_limit(), 4_096);
    assert_eq!(high.dns_routing_cache_entry_limit(), 4_096);
    assert!(low.flight_followers_per_entry() < balanced.flight_followers_per_entry());
    assert!(balanced.flight_followers_per_entry() < high.flight_followers_per_entry());
    assert!(low.flight_retained_bytes() < balanced.flight_retained_bytes());
    assert!(balanced.flight_retained_bytes() < high.flight_retained_bytes());
    assert_eq!(low.upstream_candidate_race_width(), 2);
    assert_eq!(balanced.upstream_candidate_race_width(), 2);
    assert_eq!(high.upstream_candidate_race_width(), 2);
    assert!(low.tcp_connections_per_route() < balanced.tcp_connections_per_route());
    assert!(balanced.tcp_connections_per_route() < high.tcp_connections_per_route());
    assert!(low.tcp_requests_per_connection() < balanced.tcp_requests_per_connection());
    assert!(balanced.tcp_requests_per_connection() < high.tcp_requests_per_connection());
    assert!(low.bind_udp_inflight() < balanced.bind_udp_inflight());
    assert!(balanced.bind_udp_inflight() < high.bind_udp_inflight());
    assert_eq!(low.bind_tcp_connections(), 64);
    assert_eq!(balanced.bind_tcp_connections(), 512);
    assert_eq!(high.bind_tcp_connections(), 1_024);
    assert_eq!(low.bind_tcp_listen_backlog(), 128);
    assert_eq!(balanced.bind_tcp_listen_backlog(), 512);
    assert_eq!(high.bind_tcp_listen_backlog(), 1_024);
    assert!(low.bind_tcp_connections() < balanced.bind_tcp_connections());
    assert!(balanced.bind_tcp_connections() < high.bind_tcp_connections());
    assert!(low.bind_tcp_queries() < balanced.bind_tcp_queries());
    assert!(balanced.bind_tcp_queries() < high.bind_tcp_queries());
    assert!(low.bind_tcp_queries_per_connection() < balanced.bind_tcp_queries_per_connection());
    assert!(balanced.bind_tcp_queries_per_connection() < high.bind_tcp_queries_per_connection());

    for resources in [low, balanced, high] {
        let route_capacity = resources
            .tcp_connections_per_route()
            .checked_mul(resources.tcp_requests_per_connection())
            .expect("DNS TCP route capacity must fit usize");
        assert!(route_capacity >= resources.tcp_requests_per_connection());
        assert!(resources.flight_followers_per_entry() > 0);
        assert!(resources.flight_retained_bytes() > 0);
        assert!(resources.upstream_candidate_race_width() <= 2);
        assert!(resources.bind_tcp_queries_per_connection() <= resources.bind_tcp_queries());
        let contract = resources.json();
        assert_eq!(
            contract["flightEntryLimit"],
            json!(resources.flight_entry_limit())
        );
        assert_eq!(
            contract["dnsCacheEntryLimit"],
            json!(resources.dns_cache_entry_limit())
        );
        assert_eq!(
            contract["upstreamCandidateRaceWidth"],
            json!(resources.upstream_candidate_race_width())
        );
        assert_eq!(
            contract["flightFollowersPerEntry"],
            json!(resources.flight_followers_per_entry())
        );
        assert_eq!(
            contract["flightRetainedBytes"],
            json!(resources.flight_retained_bytes())
        );
        assert_eq!(
            contract["tcpConnectionsPerRoute"],
            json!(resources.tcp_connections_per_route())
        );
        assert_eq!(
            contract["tcpRequestsPerConnection"],
            json!(resources.tcp_requests_per_connection())
        );
    }
}

#[test]
fn resident_runtime_profiles_bound_tcp_and_udp_resources() {
    assert_eq!(
        ResidentRuntimeProfile::LowMemory.tcp_runtime_workers_default(64),
        LOW_MEMORY_TCP_RUNTIME_WORKERS_MAX
    );
    assert_eq!(
        ResidentRuntimeProfile::Balanced.tcp_runtime_workers_default(64),
        BALANCED_TCP_RUNTIME_WORKERS_MAX
    );
    assert_eq!(
        ResidentRuntimeProfile::HighPerformance.tcp_runtime_workers_default(64),
        HIGH_PERFORMANCE_TCP_RUNTIME_WORKERS_MAX
    );
    assert_eq!(
        ResidentRuntimeProfile::Balanced.tcp_runtime_workers_default(1),
        1
    );
    assert!(
        ResidentRuntimeProfile::LowMemory.tcp_connection_limit_default()
            < ResidentRuntimeProfile::Balanced.tcp_connection_limit_default()
    );
    assert!(
        ResidentRuntimeProfile::Balanced.tcp_connection_limit_default()
            < ResidentRuntimeProfile::HighPerformance.tcp_connection_limit_default()
    );
    assert_eq!(
        TcpRelayResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory)
            .tcp_relay_buffer_bytes(),
        16 * 1024
    );
    assert_eq!(
        TcpRelayResourceProfile::from_runtime_profile(ResidentRuntimeProfile::Balanced)
            .tcp_relay_buffer_bytes(),
        64 * 1024
    );
    assert!(
        ResidentRuntimeProfile::LowMemory.quic_endpoint_limit_default()
            < ResidentRuntimeProfile::Balanced.quic_endpoint_limit_default()
    );
    assert!(
        ResidentRuntimeProfile::Balanced.quic_endpoint_limit_default()
            < ResidentRuntimeProfile::HighPerformance.quic_endpoint_limit_default()
    );
    assert!(
        ResidentRuntimeProfile::LowMemory.quic_endpoint_charged_bytes_default()
            < ResidentRuntimeProfile::Balanced.quic_endpoint_charged_bytes_default()
    );
    assert!(
        ResidentRuntimeProfile::Balanced.quic_endpoint_charged_bytes_default()
            < ResidentRuntimeProfile::HighPerformance.quic_endpoint_charged_bytes_default()
    );
    let low_quic_udp =
        QuicUdpDatagramResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory);
    let balanced_quic_udp =
        QuicUdpDatagramResourceProfile::from_runtime_profile(ResidentRuntimeProfile::Balanced);
    let high_quic_udp = QuicUdpDatagramResourceProfile::from_runtime_profile(
        ResidentRuntimeProfile::HighPerformance,
    );
    assert!(low_quic_udp.pending_fragment_packets() < balanced_quic_udp.pending_fragment_packets());
    assert!(
        balanced_quic_udp.pending_fragment_packets() < high_quic_udp.pending_fragment_packets()
    );
    assert!(low_quic_udp.pending_fragment_bytes() < balanced_quic_udp.pending_fragment_bytes());
    assert!(balanced_quic_udp.pending_fragment_bytes() < high_quic_udp.pending_fragment_bytes());
    assert!(low_quic_udp.packet_id_lease_ranges() < balanced_quic_udp.packet_id_lease_ranges());
    assert!(balanced_quic_udp.packet_id_lease_ranges() < high_quic_udp.packet_id_lease_ranges());
    assert!(low_quic_udp.pmtu_retries() < balanced_quic_udp.pmtu_retries());
    assert!(balanced_quic_udp.pmtu_retries() < high_quic_udp.pmtu_retries());
    assert_eq!(low_quic_udp.fragment_ttl(), Duration::from_secs(10));
    assert_eq!(low_quic_udp.packet_id_lease_ttl(), Duration::from_secs(10));
    assert_eq!(
        low_quic_udp.fragment_quarantine_ttl(),
        Duration::from_secs(10)
    );
    let low_hysteria2 =
        Hysteria2OwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory);
    let balanced_hysteria2 =
        Hysteria2OwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::Balanced);
    let high_hysteria2 = Hysteria2OwnerResourceProfile::from_runtime_profile(
        ResidentRuntimeProfile::HighPerformance,
    );
    assert!(low_hysteria2.owner_limit() < balanced_hysteria2.owner_limit());
    assert!(balanced_hysteria2.owner_limit() < high_hysteria2.owner_limit());
    assert!(low_hysteria2.command_queue_depth() < balanced_hysteria2.command_queue_depth());
    assert!(balanced_hysteria2.command_queue_depth() < high_hysteria2.command_queue_depth());
    assert_eq!(low_hysteria2.logical_lease_limit(), None);
    assert_eq!(balanced_hysteria2.logical_lease_limit(), None);
    assert_eq!(high_hysteria2.logical_lease_limit(), None);
    assert!(
        low_hysteria2.logical_lease_soft_watermark()
            < balanced_hysteria2.logical_lease_soft_watermark()
    );
    assert!(
        balanced_hysteria2.logical_lease_soft_watermark()
            < high_hysteria2.logical_lease_soft_watermark()
    );
    assert_eq!(low_hysteria2.udp_session_limit(), None);
    assert_eq!(balanced_hysteria2.udp_session_limit(), None);
    assert_eq!(high_hysteria2.udp_session_limit(), None);
    assert_eq!(balanced_hysteria2.udp_session_soft_watermark(), 512);
    assert!(
        low_hysteria2.udp_session_soft_watermark()
            < balanced_hysteria2.udp_session_soft_watermark()
    );
    assert!(
        balanced_hysteria2.udp_session_soft_watermark()
            < high_hysteria2.udp_session_soft_watermark()
    );
    assert!(low_hysteria2.udp_session_queue_depth() < balanced_hysteria2.udp_session_queue_depth());
    assert!(
        balanced_hysteria2.udp_session_queue_depth() < high_hysteria2.udp_session_queue_depth()
    );
    assert!(low_hysteria2.udp_session_queue_bytes() < balanced_hysteria2.udp_session_queue_bytes());
    assert!(
        balanced_hysteria2.udp_session_queue_bytes() < high_hysteria2.udp_session_queue_bytes()
    );
    assert!(low_hysteria2.udp_owner_queue_bytes() < balanced_hysteria2.udp_owner_queue_bytes());
    assert!(balanced_hysteria2.udp_owner_queue_bytes() < high_hysteria2.udp_owner_queue_bytes());
    assert!(
        low_hysteria2.udp_session_quarantine_limit()
            < balanced_hysteria2.udp_session_quarantine_limit()
    );
    assert!(
        balanced_hysteria2.udp_session_quarantine_limit()
            < high_hysteria2.udp_session_quarantine_limit()
    );
    assert_eq!(
        low_hysteria2.udp_session_quarantine_ttl(),
        balanced_hysteria2.udp_session_quarantine_ttl()
    );
    assert!(low_hysteria2.retry_cooldown() > balanced_hysteria2.retry_cooldown());
    assert!(balanced_hysteria2.retry_cooldown() > high_hysteria2.retry_cooldown());
    assert!(
        low_hysteria2.initial_connect_attempt_limit()
            < balanced_hysteria2.initial_connect_attempt_limit()
    );
    assert!(
        balanced_hysteria2.initial_connect_attempt_limit()
            < high_hysteria2.initial_connect_attempt_limit()
    );
    assert_eq!(low_hysteria2.port_hop_transition_socket_limit(), 3);
    assert_eq!(
        low_hysteria2.port_hop_transition_socket_limit(),
        high_hysteria2.port_hop_transition_socket_limit()
    );
    assert_eq!(
        ResidentRuntimeProfile::LowMemory.udp_runtime_shards_default(64),
        2
    );
    assert_eq!(
        ResidentRuntimeProfile::Balanced.udp_runtime_shards_default(1),
        1
    );
    for (profile, depth, per_shard) in [
        (ResidentRuntimeProfile::LowMemory, 256, 128),
        (ResidentRuntimeProfile::Balanced, 512, 128),
        (ResidentRuntimeProfile::HighPerformance, 2_048, 256),
    ] {
        assert_eq!(profile.udp_dispatch_queue_depth_default(), depth);
        assert_eq!(
            depth.div_ceil(profile.udp_runtime_shards_default(8)),
            per_shard
        );
    }
    assert!(
        ResidentRuntimeProfile::LowMemory.udp_session_soft_watermark_default()
            < ResidentRuntimeProfile::Balanced.udp_session_soft_watermark_default()
    );
    assert!(
        ResidentRuntimeProfile::Balanced.udp_session_soft_watermark_default()
            < ResidentRuntimeProfile::HighPerformance.udp_session_soft_watermark_default()
    );
}

#[test]
fn udp_session_idle_lifecycle_scales_without_shortening_proxy_sessions_too_far() {
    let low = ResidentRuntimeProfile::LowMemory;
    let balanced = ResidentRuntimeProfile::Balanced;
    let high = ResidentRuntimeProfile::HighPerformance;

    assert_eq!(low.udp_session_idle_timeout(), Duration::from_secs(60));
    assert_eq!(
        balanced.udp_session_idle_timeout(),
        Duration::from_secs(120)
    );
    assert_eq!(
        high.udp_session_idle_timeout(),
        RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX
    );
    assert_eq!(
        low.udp_proxy_session_idle_timeout(),
        balanced.udp_proxy_session_idle_timeout()
    );
    assert_eq!(
        balanced.udp_proxy_session_idle_timeout(),
        Duration::from_secs(120)
    );
    assert_eq!(
        high.udp_proxy_session_idle_timeout(),
        RESIDENT_UDP_SESSION_IDLE_TIMEOUT_MAX
    );
}

#[test]
fn resident_runtime_profile_reports_invalid_values() {
    let automatic = automatic_profile_decision_for_capacities(
        Some(16 * GIBIBYTE),
        Some((512 * MEBIBYTE, "cgroup-v2-memory.max")),
    );
    let selected = select_resident_runtime_profile_with_auto(Some("high"), automatic.clone());
    assert_eq!(selected.profile, ResidentRuntimeProfile::HighPerformance);
    assert_eq!(selected.source, "env");

    let invalid = select_resident_runtime_profile_with_auto(Some("unknown"), automatic);
    assert_eq!(invalid.profile, ResidentRuntimeProfile::Balanced);
    assert_eq!(invalid.source, "invalid-env-fallback");
    assert_eq!(invalid.invalid_value.as_deref(), Some("unknown"));
}

#[test]
fn h2_receive_windows_are_profile_bounded_and_monotonic() {
    let low =
        H2CarrierOwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory);
    let balanced =
        H2CarrierOwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::Balanced);
    let high = H2CarrierOwnerResourceProfile::from_runtime_profile(
        ResidentRuntimeProfile::HighPerformance,
    );

    assert!(low.stream_receive_window_bytes() < balanced.stream_receive_window_bytes());
    assert!(balanced.stream_receive_window_bytes() < high.stream_receive_window_bytes());
    assert!(low.connection_receive_window_bytes() < balanced.connection_receive_window_bytes());
    assert!(balanced.connection_receive_window_bytes() < high.connection_receive_window_bytes());
    for profile in [low, balanced, high] {
        assert!(profile.connection_receive_window_bytes() >= profile.stream_receive_window_bytes());
    }
}

#[test]
fn meek_response_limits_scale_with_the_runtime_profile() {
    let low = MeekTransportResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory);
    let balanced =
        MeekTransportResourceProfile::from_runtime_profile(ResidentRuntimeProfile::Balanced);
    let high =
        MeekTransportResourceProfile::from_runtime_profile(ResidentRuntimeProfile::HighPerformance);

    assert!(low.response_header_bytes() < balanced.response_header_bytes());
    assert!(balanced.response_header_bytes() < high.response_header_bytes());
    assert!(low.response_body_bytes() < balanced.response_body_bytes());
    assert!(balanced.response_body_bytes() < high.response_body_bytes());
    assert!(low.owner_limit() < balanced.owner_limit());
    assert!(balanced.owner_limit() < high.owner_limit());
    assert!(low.physical_connection_limit() < balanced.physical_connection_limit());
    assert!(balanced.physical_connection_limit() < high.physical_connection_limit());
    assert!(low.idle_connection_limit() < balanced.idle_connection_limit());
    assert!(balanced.idle_connection_limit() < high.idle_connection_limit());
    assert!(low.idle_connection_timeout() < balanced.idle_connection_timeout());
    assert!(balanced.idle_connection_timeout() < high.idle_connection_timeout());
    assert!(low.physical_connections_per_owner() > 0);
    assert_eq!(
        balanced.response_wire_bytes(),
        balanced
            .response_header_bytes()
            .saturating_add(balanced.response_body_bytes())
    );
}

#[test]
fn vless_mux_owner_limits_scale_with_the_runtime_profile() {
    let low = VlessMuxOwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory);
    let balanced =
        VlessMuxOwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::Balanced);
    let high =
        VlessMuxOwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::HighPerformance);

    assert!(low.owner_limit() < balanced.owner_limit());
    assert!(balanced.owner_limit() < high.owner_limit());
    assert!(low.physical_connection_limit() < balanced.physical_connection_limit());
    assert!(balanced.physical_connection_limit() < high.physical_connection_limit());
    assert!(low.logical_streams_per_physical() < balanced.logical_streams_per_physical());
    assert!(balanced.logical_streams_per_physical() < high.logical_streams_per_physical());
    assert!(low.logical_buffer_bytes() < balanced.logical_buffer_bytes());
    assert!(balanced.logical_buffer_bytes() < high.logical_buffer_bytes());
    assert!(low.frame_bytes() <= usize::from(u16::MAX));
    assert!(balanced.frame_bytes() <= usize::from(u16::MAX));
    assert!(high.frame_bytes() <= usize::from(u16::MAX));
    assert!(low.idle_timeout() < balanced.idle_timeout());
    assert!(balanced.idle_timeout() < high.idle_timeout());
}

#[test]
fn dns_tcp_udp_hedge_profiles_trade_duplicate_work_for_tail_latency() {
    let low = ResidentDnsResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory)
        .tcp_udp_hedge();
    let balanced =
        ResidentDnsResourceProfile::from_runtime_profile(ResidentRuntimeProfile::Balanced)
            .tcp_udp_hedge();
    let high =
        ResidentDnsResourceProfile::from_runtime_profile(ResidentRuntimeProfile::HighPerformance)
            .tcp_udp_hedge();

    assert_eq!(low.initial_delay(), Duration::from_millis(500));
    assert_eq!(low.minimum_delay(), Duration::from_millis(400));
    assert_eq!(low.maximum_delay(), Duration::from_millis(500));
    assert_eq!(balanced.initial_delay(), Duration::from_millis(400));
    assert_eq!(balanced.minimum_delay(), Duration::from_millis(300));
    assert_eq!(balanced.maximum_delay(), Duration::from_millis(500));
    assert_eq!(high.initial_delay(), Duration::from_millis(300));
    assert_eq!(high.minimum_delay(), Duration::from_millis(300));
    assert_eq!(high.maximum_delay(), Duration::from_millis(500));
    assert_eq!(balanced.learning_samples(), 16);
    assert!(low.initial_delay() > balanced.initial_delay());
    assert!(balanced.initial_delay() > high.initial_delay());
    assert!(low.minimum_delay() > balanced.minimum_delay());
    assert_eq!(balanced.minimum_delay(), high.minimum_delay());
    assert_eq!(low.maximum_delay(), balanced.maximum_delay());
    assert_eq!(balanced.maximum_delay(), high.maximum_delay());
}

#[test]
fn preparing_a_profile_scopes_dns_and_transport_limits_to_the_compiler_thread() {
    if std::env::var_os(RESIDENT_RUNTIME_PROFILE_ENV).is_some() {
        return;
    }
    let before = ResidentRuntimeProfileSelection::selected().profile;
    let observed = with_prepared_runtime_profile("low-memory", || {
        assert_eq!(
            ResidentDnsResourceProfile::selected().dns_cache_entry_limit(),
            8192
        );
        assert_eq!(
            TcpRelayResourceProfile::selected().tcp_relay_buffer_bytes(),
            16384
        );
        with_prepared_runtime_profile("auto", || {
            assert_eq!(ResidentRuntimeProfileSelection::selected().profile, before);
            assert_eq!(
                TcpRelayResourceProfile::selected(),
                TcpRelayResourceProfile::from_runtime_profile(before)
            );
        });
        with_prepared_runtime_profile("high-performance", || {
            let high = ResidentRuntimeProfile::HighPerformance;
            assert_eq!(
                ResidentDnsResourceProfile::selected().dns_cache_entry_limit(),
                65536
            );
            assert_eq!(
                Hysteria2OwnerResourceProfile::selected(),
                Hysteria2OwnerResourceProfile::from_runtime_profile(high)
            );
            assert_eq!(
                AnyTlsOwnerResourceProfile::selected(),
                AnyTlsOwnerResourceProfile::from_runtime_profile(high)
            );
        });
        assert_eq!(
            ResidentRuntimeProfileSelection::selected().profile,
            ResidentRuntimeProfile::LowMemory
        );
        std::thread::spawn(|| ResidentRuntimeProfileSelection::selected().profile)
            .join()
            .unwrap()
    });
    assert_eq!(observed, before);
    assert_eq!(ResidentRuntimeProfileSelection::selected().profile, before);
}

#[test]
fn quic_profiles_keep_reserved_streams_outside_the_usable_pool_budget() {
    use ResidentRuntimeProfile::{Balanced, HighPerformance, LowMemory};

    let contract = resident_runtime_profile_contract();
    for (profile, target, connections, reserved) in [
        (LowMemory, 64, 2, 1),
        (Balanced, 256, 4, 3),
        (HighPerformance, 1_024, 8, 5),
    ] {
        let tuic = TuicOwnerResourceProfile::from_runtime_profile(profile);
        let juicity = JuicityOwnerResourceProfile::from_runtime_profile(profile);
        assert_eq!(tuic.udp_association_limit(), target);
        assert!(tuic.logical_lease_limit() >= target);
        assert_eq!(juicity.connections_per_pool(), connections);
        assert_eq!(juicity.reserved_streams_per_connection(), reserved);
        assert_eq!(
            juicity.usable_streams_per_connection() * connections,
            target
        );
        let item = contract["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["name"] == profile.name())
            .unwrap();
        assert_eq!(item["tuicUdpAssociationsPerConnection"], target);
        assert_eq!(item["juicityUsableStreamsPerPool"], target);
        assert_eq!(
            item["juicityUsableStreamsPerConnection"],
            target / connections
        );
        assert_eq!(item["juicityReservedStreamsPerConnection"], reserved);
        assert_eq!(item["juicityConnectionsPerPool"], connections);
    }
}
