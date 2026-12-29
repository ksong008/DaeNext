use super::*;

pub(super) fn prefer_resident_latency_snapshot_state(
    next: ResidentDialerLatencySnapshotState,
    current: ResidentDialerLatencySnapshotState,
) -> bool {
    match (next.ok && next.alive, current.ok && current.alive) {
        (true, false) => return true,
        (false, true) => return false,
        (true, true) => return next.latency_ms < current.latency_ms,
        (false, false) => {}
    }
    match (next.ok, current.ok) {
        (true, false) => true,
        (false, true) => false,
        _ => next.checked_at_unix > current.checked_at_unix,
    }
}

pub(super) fn preferred_resident_tcp_latency_snapshot_state(
    dialer: &Dialer,
    network_types: &[NetworkType],
) -> ResidentDialerLatencySnapshotState {
    network_types
        .iter()
        .copied()
        .map(|network_type| ResidentDialerLatencySnapshotState::from_dialer(dialer, network_type))
        .reduce(|current, next| {
            if prefer_resident_latency_snapshot_state(next, current) {
                next
            } else {
                current
            }
        })
        .unwrap_or(ResidentDialerLatencySnapshotState {
            network_type: NetworkType::TCP4,
            latency_ms: 0,
            alive: false,
            checked_at_unix: 0,
            ok: false,
            health_state: HealthState::Unknown,
            last_success_at_unix: 0,
            last_failure_at_unix: 0,
            last_unknown_at_unix: 0,
        })
}

pub(crate) fn resident_latency_message(ok: bool, alive: bool, latency_ms: i64) -> String {
    if !ok {
        "no latency result".to_owned()
    } else if alive {
        format!("{latency_ms}ms")
    } else {
        "unavailable".to_owned()
    }
}

impl ResidentProxyGroupPlan {
    pub(crate) fn fixed_single_for_test(mut proxy: ResidentProxyPlan) -> Self {
        proxy.materialize_execution();
        let udp_check_addr = SocketAddr::new(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            ::dns::ACTIVE_DNS_DEFAULT_TARGET_PORT,
        );
        let tcp_check_addr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 80);
        let tcp_check_host = tcp_check_addr.ip().to_string();
        let tcp_check_target = ResidentTcpCheckTarget {
            target: tcp_check_addr.to_string(),
            network_type: Some(NetworkType::TCP4),
        };
        let udp_check_target = ResidentUdpCheckTarget::literal(udp_check_addr);
        let group_name = proxy.group_name.clone();
        let candidates = vec![ResidentProxyCandidatePlan {
            match_index: 0,
            annotation_add_latency_ms: 0,
            link: Arc::from(proxy.node_tag.as_str()),
            link_hash: link_hash(&proxy.node_tag),
            execution_identity: execution_link_hash(&proxy.node_tag),
            redacted_link_source: redacted_link_source(&proxy.node_tag),
            binding: ResidentProxyBinding::configuration(Arc::new(proxy))
                .expect("materialized fixed test proxy binding"),
            data_udp_observation: Arc::new(ResidentDataUdpObservation::default()),
        }];
        let probe_profile = Arc::new(ResidentProbeProfile::new(
            ResidentTcpCheckPlan {
                scheme: "http".to_owned(),
                target: tcp_check_target.target.clone(),
                targets: vec![tcp_check_target],
                host: tcp_check_host.clone(),
                path: "/".to_owned(),
                method: "HEAD".to_owned(),
                expected_status: Vec::new(),
                resolver: ResidentHealthTargetResolver::new(
                    tcp_check_host,
                    80,
                    vec![tcp_check_addr],
                    Some(udp_check_addr),
                    0,
                    Duration::from_secs(30),
                ),
            },
            ResidentUdpCheckPlan {
                target: udp_check_target.clone(),
                targets: vec![udp_check_target],
                host: "localhost".to_owned(),
                lookup_host: "connectivitycheck.gstatic.com.".to_owned(),
                resolver: ResidentHealthTargetResolver::new(
                    udp_check_addr.ip().to_string(),
                    udp_check_addr.port(),
                    vec![udp_check_addr],
                    Some(udp_check_addr),
                    0,
                    Duration::from_secs(30),
                ),
            },
            RESIDENT_TCP_LATENCY_PROBE_TIMEOUT,
        ));
        let probe_candidates = share_group_probe_plans(&candidates, Arc::clone(&probe_profile));
        let mut candidate_index_by_node_tag =
            std::collections::HashMap::with_capacity(candidates.len());
        for (index, candidate) in candidates.iter().enumerate() {
            candidate_index_by_node_tag
                .entry(candidate.binding.plan().node_tag.clone())
                .or_insert(index);
        }
        Self {
            group_name,
            health_generation: 0,
            observed: (0..candidates.len() * NETWORK_TYPE_COLLECTION_COUNT)
                .map(|_| AtomicU64::new(0))
                .collect(),
            group_policy: ResidentGroupPolicyPlan::Fixed { index: 0 },
            matched_candidate_count: 1,
            candidates,
            candidate_index_by_node_tag: Arc::new(candidate_index_by_node_tag),
            selector: Arc::new(std::sync::RwLock::new(DialerGroup::new(
                "test",
                vec![Dialer::new("test", "")],
                vec![Annotation::default()],
                SelectionPolicy::Fixed { index: 0 },
                true,
                0,
            ))),
            check_interval: Duration::from_secs(30),
            probe_profile,
            probe_candidates,
            resuscitation_last_unix_ms: Arc::new(
                (0..NETWORK_TYPE_COLLECTION_COUNT)
                    .map(|_| AtomicI64::new(0))
                    .collect(),
            ),
            health_bootstrap: ResidentGroupHealthBootstrap::new(1),
        }
    }
}
