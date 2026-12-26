use super::*;

#[test]
fn resident_dataplane_latency_seed_selects_dynamic_group_candidate() {
    let config = two_node_latency_config(
        "",
        r#"
        filter: name(node_a, node_b)
        policy: min
        "#,
    );
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    assert!(group.select_proxy_for_tcp().is_err());

    let node_b_hash = group
        .probe_candidates()
        .iter()
        .find(|candidate| candidate.node_tag.as_str() == "node_b")
        .unwrap()
        .link_hash
        .clone();
    group
        .apply_health_seed_snapshot(&serde_json::json!({
            "linkHash": node_b_hash.as_str(),
            "latencyMs": 25,
            "alive": true,
            "checkedAtUnix": 42,
            "scope": "proxy-tcp-check",
        }))
        .unwrap();

    assert_eq!(group.select_proxy_for_tcp().unwrap().node_tag, "node_b");
    assert!(group.select_proxy_for_udp().is_err());
}

#[test]
fn resident_dataplane_database_health_seed_is_bounded_by_check_interval() {
    let config = two_node_latency_config(
        "check_interval: 30s",
        r#"
        filter: name(node_a, node_b)
        policy: min
        "#,
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let fresh_plan = build_resident_dataplane_plan(&config).unwrap();
    let fresh_group = fresh_plan.default_proxy_group().unwrap();
    let candidate = fresh_group
        .probe_candidates()
        .iter()
        .find(|candidate| candidate.node_tag.as_str() == "node_b")
        .unwrap()
        .clone();
    assert_eq!(
        fresh_group
            .apply_health_seed_snapshot(&serde_json::json!({
                "executionIdentity": candidate.execution_identity.as_str(),
                "networkDimension": NetworkType::TCP4.dimension_name(),
                "latencyMs": 25,
                "alive": true,
                "checkedAtUnix": now,
                "seedSource": "database",
            }))
            .unwrap(),
        1
    );

    let expired_plan = build_resident_dataplane_plan(&config).unwrap();
    let expired_group = expired_plan.default_proxy_group().unwrap();
    assert_eq!(
        expired_group
            .apply_health_seed_snapshot(&serde_json::json!({
                "executionIdentity": candidate.execution_identity.as_str(),
                "networkDimension": NetworkType::TCP4.dimension_name(),
                "latencyMs": 25,
                "alive": true,
                "checkedAtUnix": now - 61,
                "seedSource": "database",
            }))
            .unwrap(),
        0
    );
    assert!(expired_group.select_proxy_for_tcp().is_err());
}

#[test]
fn resident_dataplane_latency_snapshots_follow_configured_tcp_ip_family() {
    let tcp_check = latency_tcp_ipv6_check_url();
    let config = two_node_latency_config(
        "",
        &format!(
            r#"
        filter: name(node_a, node_b)
        policy: min
        tcp_check_url: '{tcp_check}'
        "#
        ),
    );
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    group
        .record_check_result("node_a", NetworkType::TCP6, Some(33), 7)
        .unwrap();

    let snapshot = group
        .latency_snapshots()
        .into_iter()
        .find(|snapshot| snapshot.node_tag == "node_a")
        .unwrap();
    assert_eq!(snapshot.network_type, NetworkType::TCP6);
    assert_eq!(snapshot.latency_ms, Some(33));
    assert!(snapshot.alive);
    assert_eq!(snapshot.checked_at_unix, 7);
}

#[test]
fn resident_dataplane_latency_seed_uses_snapshot_ip_family_when_present() {
    let tcp_check = latency_tcp_ipv6_check_url();
    let udp_check = latency_udp_ipv6_check_dns();
    let config = two_node_latency_config(
        "",
        &format!(
            r#"
        filter: name(node_a, node_b)
        policy: min
        tcp_check_url: '{tcp_check}'
        udp_check_dns: '{udp_check}'
        "#
        ),
    );
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    assert!(
        group
            .select_proxy_for_tcp_network(NetworkType::TCP6)
            .is_err()
    );

    let node_b_hash = group
        .probe_candidates()
        .iter()
        .find(|candidate| candidate.node_tag.as_str() == "node_b")
        .unwrap()
        .link_hash
        .clone();
    let applied = group
        .apply_health_seed_snapshot(&serde_json::json!({
            "linkHash": node_b_hash.as_str(),
            "latencyMs": 25,
            "alive": true,
            "checkedAtUnix": 42,
            "networkType": NetworkType::TCP6.string_without_dns(),
        }))
        .unwrap();

    assert_eq!(applied, 1);
    assert_eq!(
        group
            .select_proxy_for_tcp_network(NetworkType::TCP6)
            .unwrap()
            .node_tag,
        "node_b"
    );
    assert!(
        group
            .select_proxy_for_udp_network(NetworkType::DNS_UDP6)
            .is_err()
    );
}

#[test]
fn resident_dataplane_legacy_latency_seed_does_not_invent_ipv6_state() {
    let tcp_check = latency_tcp_ipv6_check_url();
    let udp_check = latency_udp_ipv6_check_dns();
    let config = two_node_latency_config(
        "",
        &format!(
            r#"
        filter: name(node_a, node_b)
        policy: min
        tcp_check_url: '{tcp_check}'
        udp_check_dns: '{udp_check}'
        "#
        ),
    );
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    let node_b_hash = group
        .probe_candidates()
        .iter()
        .find(|candidate| candidate.node_tag.as_str() == "node_b")
        .unwrap()
        .link_hash
        .clone();
    let applied = group
        .apply_health_seed_snapshot(&serde_json::json!({
            "linkHash": node_b_hash.as_str(),
            "latencyMs": 25,
            "alive": true,
            "checkedAtUnix": 42,
        }))
        .unwrap();

    assert_eq!(applied, 0);
    assert!(
        group
            .select_proxy_for_tcp_network(NetworkType::TCP6)
            .is_err()
    );
}

#[test]
fn resident_dataplane_health_seed_restores_dead_and_unavailable_exact_dimensions() {
    let config = two_node_latency_config(
        "",
        r#"
        filter: name(node_a, node_b)
        policy: min
        "#,
    );
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    let candidate = group
        .probe_candidates()
        .iter()
        .find(|candidate| candidate.node_tag.as_str() == "node_b")
        .unwrap()
        .clone();

    for (network_type, health_state, checked_at) in [
        (NetworkType::TCP4, HealthState::Dead, 41),
        (NetworkType::TCP6, HealthState::Unavailable, 42),
    ] {
        let applied = group
            .apply_health_seed_snapshot(&serde_json::json!({
                "executionIdentity": candidate.execution_identity.as_str(),
                "linkHash": candidate.link_hash.as_str(),
                "networkDimension": network_type.dimension_name(),
                "healthState": health_state.as_str(),
                "alive": false,
                "latencyMs": null,
                "checkedAtUnix": checked_at,
                "lastFailureAtUnix": if health_state == HealthState::Dead { checked_at } else { 0 },
                "targetIdentity": group.health_target_identity(network_type),
            }))
            .unwrap();
        assert_eq!(applied, 1);
    }

    let snapshots = group.health_state_snapshots();
    let tcp4 = snapshots
        .iter()
        .find(|snapshot| {
            snapshot.node_tag == "node_b" && snapshot.network_type == NetworkType::TCP4
        })
        .unwrap();
    let tcp6 = snapshots
        .iter()
        .find(|snapshot| {
            snapshot.node_tag == "node_b" && snapshot.network_type == NetworkType::TCP6
        })
        .unwrap();
    assert_eq!(tcp4.health_state, HealthState::Dead);
    assert_eq!(tcp4.latency_ms, None);
    assert_eq!(tcp4.last_failure_at_unix, 41);
    assert_eq!(tcp6.health_state, HealthState::Unavailable);
    assert_eq!(tcp6.latency_ms, None);
    assert_ne!(tcp4.latency_ms, Some(dae_outbound::dialer::TIMEOUT_MS));
    assert_ne!(tcp6.latency_ms, Some(dae_outbound::dialer::TIMEOUT_MS));
}

#[test]
fn resident_dataplane_health_unknown_preserves_last_known_state_and_freshness() {
    let config = two_node_latency_config(
        "",
        r#"
        filter: name(node_a, node_b)
        policy: min
        "#,
    );
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    group
        .record_health_state(
            "node_b",
            NetworkType::TCP4,
            HealthState::Alive,
            Some(27),
            10,
        )
        .unwrap();
    group
        .record_health_state("node_b", NetworkType::TCP4, HealthState::Unknown, None, 11)
        .unwrap();

    let snapshot = group
        .health_state_snapshots()
        .into_iter()
        .find(|snapshot| {
            snapshot.node_tag == "node_b" && snapshot.network_type == NetworkType::TCP4
        })
        .unwrap();
    assert_eq!(snapshot.health_state, HealthState::Alive);
    assert_eq!(snapshot.latency_ms, Some(27));
    assert_eq!(snapshot.last_success_at_unix, 10);
    assert_eq!(snapshot.last_unknown_at_unix, 11);
}

#[test]
fn resident_dataplane_health_seed_uses_execution_and_target_identity() {
    let config = two_node_latency_config(
        "",
        r#"
        filter: name(node_a, node_b)
        policy: min
        "#,
    );
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    let candidate = group
        .probe_candidates()
        .iter()
        .find(|candidate| candidate.node_tag.as_str() == "node_b")
        .unwrap()
        .clone();
    let snapshot = serde_json::json!({
        "executionIdentity": candidate.execution_identity.as_str(),
        "linkHash": link_hash("display-name-only-change"),
        "networkDimension": NetworkType::TCP4.dimension_name(),
        "healthState": HealthState::Alive.as_str(),
        "alive": true,
        "latencyMs": 31,
        "checkedAtUnix": 15,
        "targetIdentity": group.health_target_identity(NetworkType::TCP4),
    });
    assert_eq!(group.apply_health_seed_snapshot(&snapshot).unwrap(), 1);

    let mut changed_execution = snapshot.clone();
    changed_execution["executionIdentity"] = serde_json::json!(execution_link_hash(
        &socks5_endpoint_fixture_url(FixtureEndpoint::Tertiary)
    ));
    assert_eq!(
        group
            .apply_health_seed_snapshot(&changed_execution)
            .unwrap(),
        0
    );

    let mut changed_target = snapshot;
    changed_target["targetIdentity"] = serde_json::json!(link_hash("changed-health-target"));
    assert_eq!(
        group.apply_health_seed_snapshot(&changed_target).unwrap(),
        0
    );
}

#[test]
fn resident_dataplane_latency_seed_does_not_change_fixed_group_selection() {
    let config = two_node_latency_config(
        "",
        r#"
        filter: name(node_a, node_b)
        policy: fixed(1)
        "#,
    );
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();
    assert_eq!(group.select_proxy_for_tcp().unwrap().node_tag, "node_b");

    let node_b_hash = group
        .probe_candidates()
        .iter()
        .find(|candidate| candidate.node_tag.as_str() == "node_b")
        .unwrap()
        .link_hash
        .clone();
    let applied = group
        .apply_health_seed_snapshot(&serde_json::json!({
            "linkHash": node_b_hash.as_str(),
            "latencyMs": 1,
            "alive": true,
            "checkedAtUnix": 42,
        }))
        .unwrap();

    assert_eq!(applied, 0);
    assert_eq!(group.select_proxy_for_tcp().unwrap().node_tag, "node_b");
    assert_eq!(group.select_proxy_for_udp().unwrap().node_tag, "node_b");
}

#[test]
fn resident_dataplane_resuscitation_is_rate_limited_and_skips_fixed() {
    let config = two_node_latency_config(
        "",
        r#"
        filter: name(node_a, node_b)
        policy: min
        "#,
    );
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = plan.default_proxy_group().unwrap();

    assert!(group.try_begin_resuscitation(NetworkType::DATA_UDP4));
    assert!(!group.try_begin_resuscitation(NetworkType::DATA_UDP4));
    assert!(group.try_begin_resuscitation(NetworkType::TCP4));

    let fixed_config = two_node_latency_config(
        "",
        r#"
        filter: name(node_a, node_b)
        policy: fixed(0)
        "#,
    );
    let fixed_plan = build_resident_dataplane_plan(&fixed_config).unwrap();
    let fixed_group = fixed_plan.default_proxy_group().unwrap();

    assert!(!fixed_group.try_begin_resuscitation(NetworkType::DATA_UDP4));
}
