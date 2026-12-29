use super::*;

#[test]
fn min_group_selector_snapshot_reports_runtime_selected_candidate() {
    let config = group_fixture::loopback_pair("min");
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = test_proxy_group(&plan);
    group
        .record_check_result("node_a", NetworkType::TCP4, Some(80), 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP4, Some(30), 2)
        .unwrap();

    let snapshot = resident_group_selector_snapshot(group);

    assert_eq!(snapshot["group"], json!("proxy"));
    assert_eq!(snapshot["policy"], json!("min"));
    assert_eq!(snapshot["selectedNodeTag"], json!("node_b"));
    assert_eq!(snapshot["selectedNetworkType"], json!("tcp4"));
    assert_eq!(snapshot["selectedNetworkDimension"], json!("tcp4"));
    assert_eq!(snapshot["selectedHealthState"], json!("alive"));
    assert_eq!(snapshot["selectedLatencyMs"], json!(30));
    assert_eq!(snapshot["aliveCandidateCount"], json!(2));
    assert!(
        snapshot["healthDimensions"]
            .as_array()
            .is_some_and(|dimensions| dimensions.iter().any(|dimension| {
                dimension["nodeTag"] == json!("node_b")
                    && dimension["networkDimension"] == json!("tcp4")
                    && dimension["healthState"] == json!("alive")
            }))
    );
}

#[test]
fn min_group_selector_snapshot_uses_next_network_type_when_primary_is_dead() {
    let config = group_fixture::loopback_pair("min");
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = test_proxy_group(&plan);
    group
        .record_check_result("node_a", NetworkType::TCP4, None, 1)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP4, None, 2)
        .unwrap();
    group
        .record_check_result("node_a", NetworkType::TCP6, Some(70), 3)
        .unwrap();
    group
        .record_check_result("node_b", NetworkType::TCP6, Some(20), 4)
        .unwrap();

    let snapshot = resident_group_selector_snapshot(group);

    assert_eq!(snapshot["selectedNodeTag"], json!("node_b"));
    assert_eq!(snapshot["selectedNetworkType"], json!("tcp6"));
    assert_eq!(snapshot["selectedLatencyMs"], json!(20));
    assert_eq!(snapshot["aliveCandidateCount"], json!(2));
}

#[test]
fn random_group_selector_snapshot_does_not_sample_a_current_node() {
    let config = group_fixture::loopback_pair("random");
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = test_proxy_group(&plan);

    let snapshot = resident_group_selector_snapshot(group);

    assert_eq!(snapshot["group"], json!("proxy"));
    assert_eq!(snapshot["policy"], json!("random"));
    assert!(snapshot["selectedNodeTag"].is_null());
    assert_eq!(snapshot["aliveCandidateCount"], json!(0));
    assert_eq!(
        snapshot["selectionSource"],
        json!(RUNTIME_GROUP_SELECTION_SOURCE_RANDOM)
    );
}

#[test]
fn fixed_group_selector_snapshot_reports_fixed_candidate_without_health_state() {
    let config = group_fixture::loopback_pair("fixed(1)");
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let group = test_proxy_group(&plan);

    let snapshot = resident_group_selector_snapshot(group);

    assert_eq!(snapshot["group"], json!("proxy"));
    assert_eq!(snapshot["policy"], json!("fixed"));
    assert_eq!(snapshot["selectedNodeTag"], json!("node_b"));
    assert_eq!(
        snapshot["selectionSource"],
        json!(RUNTIME_GROUP_SELECTION_SOURCE_FIXED)
    );
}

fn test_proxy_group(plan: &plan::ResidentDataplanePlan) -> &plan::ResidentProxyGroupPlan {
    plan.proxies
        .values()
        .find(|group| group.group_name == "proxy")
        .unwrap()
}

#[test]
fn streamed_selector_fields_match_sorted_public_snapshot_bytes() {
    for policy in ["min", "random", "fixed(1)"] {
        let config = group_fixture::loopback_pair(policy);
        let plan = build_resident_dataplane_plan(&config).unwrap();
        let group = test_proxy_group(&plan);
        group
            .record_check_result("node_b", NetworkType::TCP4, Some(42), 11)
            .unwrap();
        let view = selector_view(group);
        let canonical = json!(view);
        assert_eq!(
            serde_json::to_vec(&view).unwrap(),
            serde_json::to_vec(&canonical).unwrap()
        );
    }
}

#[test]
fn group_selection_generation_is_stable_for_group_map_order() {
    use sha2::Digest;
    let config = group_fixture::loopback_pair("min");
    let plan = build_resident_dataplane_plan(&config).unwrap();
    let groups = &plan.proxies.into_values().map(Arc::new).collect::<Vec<_>>();
    let reversed: Vec<_> = groups.iter().rev().cloned().collect();
    let mut expected = sha2::Sha256::new();
    for (name, value) in resident_group_selector_snapshot_map(groups) {
        for part in [name.as_bytes(), value.to_string().as_bytes()] {
            expected.update((part.len() as u64).to_be_bytes());
            expected.update(part);
        }
    }
    let digest: [u8; 32] = expected.finalize().into();
    assert_eq!(selector_digest(&reversed).unwrap(), digest);
}

#[test]
fn tcp_alive_summary_counts_unique_nodes_across_both_families() {
    for policy in ["min", "random", "min_avg10", "min_moving_avg"] {
        let config = group_fixture::loopback_pair(policy);
        let plan = build_resident_dataplane_plan(&config).unwrap();
        let group = test_proxy_group(&plan);
        let check = |node, net, ms| {
            group
                .record_health_state(node, net, dialer::HealthState::Alive, Some(ms), 1)
                .unwrap()
        };
        check("node_a", NetworkType::TCP6, 0);
        assert_eq!(
            resident_group_selector_snapshot(group)["aliveCandidateCount"],
            json!(1)
        );
        check("node_b", NetworkType::TCP6, 90);
        if policy != "random" {
            assert_eq!(
                resident_group_selector_snapshot(group)["selectedLatencyMs"],
                json!(0)
            );
        }
        check("node_a", NetworkType::TCP4, 20);
        assert_eq!(
            resident_group_selector_snapshot(group)["aliveCandidateCount"],
            json!(2)
        );
    }
}
