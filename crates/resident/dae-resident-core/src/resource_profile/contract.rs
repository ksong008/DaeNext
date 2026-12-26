use super::*;

pub fn resident_runtime_profile_contract() -> Value {
    json!({
        "env": RESIDENT_RUNTIME_PROFILE_ENV,
        "default": RESIDENT_RUNTIME_PROFILE_AUTO,
        "supported": [
            RESIDENT_RUNTIME_PROFILE_AUTO,
            RESIDENT_RUNTIME_PROFILE_LOW_MEMORY,
            RESIDENT_RUNTIME_PROFILE_BALANCED,
            RESIDENT_RUNTIME_PROFILE_HIGH_PERFORMANCE,
        ],
        "automaticSelection": {
            "capacityPolicy": "minimum finite cgroup memory limit and host MemTotal",
            "lowMemoryAtOrBelowBytes": AUTO_LOW_MEMORY_MAX_BYTES.to_string(),
            "balancedAboveBytes": AUTO_LOW_MEMORY_MAX_BYTES.to_string(),
            "highPerformanceFromBytes": AUTO_HIGH_PERFORMANCE_LOWER_BOUND_BYTES.to_string(),
            "fallback": RESIDENT_RUNTIME_PROFILE_BALANCED,
            "stableForProcessLifetime": true,
        },
        "profiles": [
            profile_contract(ResidentRuntimeProfile::LowMemory),
            profile_contract(ResidentRuntimeProfile::Balanced),
            profile_contract(ResidentRuntimeProfile::HighPerformance),
        ],
    })
}

fn profile_contract(profile: ResidentRuntimeProfile) -> Value {
    let tuic = TuicOwnerResourceProfile::from_runtime_profile(profile);
    let juicity = JuicityOwnerResourceProfile::from_runtime_profile(profile);
    let hy2 = Hysteria2OwnerResourceProfile::from_runtime_profile(profile);
    let quic = QuicUdpDatagramResourceProfile::from_runtime_profile(profile);
    json!({
        "name": profile.name(),
        "tcpRuntimeWorkersMax": profile.tcp_runtime_workers_max(),
        "tcpConnectionDefault": profile.tcp_connection_limit_default(),
        "udpSessionAdmission": {
            "mode": "automatic",
            "fixedLimit": Value::Null,
            "softWatermark": profile.udp_session_soft_watermark_default(),
        },
        "udpSessionQueueDepthDefault": profile.udp_session_queue_depth_default(),
        "udpRuntimeShardsMax": profile.udp_runtime_shards_max(),
        "udpDispatchQueueDepthDefault": profile.udp_dispatch_queue_depth_default(),
        "quicEndpointDefault": profile.quic_endpoint_limit_default(),
        "quicEndpointChargedBytesDefault": profile.quic_endpoint_charged_bytes_default(),
        "quicUdpFragmentPendingPackets": quic.pending_fragment_packets(),
        "quicUdpFragmentPendingBytes": quic.pending_fragment_bytes(),
        "quicUdpPacketIdLeaseRanges": quic.packet_id_lease_ranges(),
        "quicUdpPmtuRetries": quic.pmtu_retries(),
        "tuicUdpAssociationsPerConnection": tuic.udp_association_limit(),
        "juicityConnectionsPerPool": juicity.connections_per_pool(),
        "juicityReservedStreamsPerConnection": juicity.reserved_streams_per_connection(),
        "juicityUsableStreamsPerConnection": juicity.usable_streams_per_connection(),
        "juicityUsableStreamsPerPool": juicity.usable_streams_per_connection() * juicity.connections_per_pool(),
        "hysteria2OwnerLimit": hy2.owner_limit(),
        "hysteria2OwnerCommandQueueDepth": hy2.command_queue_depth(),
        "hysteria2LogicalLeaseAdmission": {
            "mode": "automatic",
            "fixedLimit": Value::Null,
            "softWatermark": hy2.logical_lease_soft_watermark(),
        },
        "hysteria2UdpSessionAdmission": {
            "mode": "automatic",
            "fixedLimit": Value::Null,
            "softWatermark": hy2.udp_session_soft_watermark(),
        },
        "hysteria2UdpSessionQueueDepth": hy2.udp_session_queue_depth(),
        "hysteria2UdpSessionQueueBytes": hy2.udp_session_queue_bytes(),
        "hysteria2UdpOwnerQueueBytes": hy2.udp_owner_queue_bytes(),
        "hysteria2UdpSessionQuarantineLimit": hy2.udp_session_quarantine_limit(),
        "hysteria2UdpSessionQuarantineTtlSeconds": hy2.udp_session_quarantine_ttl().as_secs(),
        "hysteria2RetryCooldownSeconds": hy2.retry_cooldown().as_secs(),
        "hysteria2InitialConnectAttemptLimit": hy2.initial_connect_attempt_limit(),
        "hysteria2PortHopTransitionSocketLimit": hy2.port_hop_transition_socket_limit(),
        "dnsFastPathConcurrencyDefault": profile.dns_fast_path_concurrency_default(),
        "dnsFastPathQueueDepthDefault": profile.dns_fast_path_queue_depth_default(),
        "dnsUdpForwarderQueueDepthDefault": profile.dns_udp_forwarder_queue_depth_default(),
        "dnsUdpForwarderPendingDefault": profile.dns_udp_forwarder_pending_limit_default(),
        "dnsUdpForwarderAttemptsDefault": profile.dns_udp_forwarder_attempts_default(),
        "dnsProxyUdpActorsDefault": profile.dns_proxy_udp_actors_default(),
        "dnsParallelResources": ResidentDnsResourceProfile::from_runtime_profile(profile).json(),
        "datapathPostflightIntervalSecondsDefault": profile.datapath_postflight_interval_seconds_default(),
    })
}
