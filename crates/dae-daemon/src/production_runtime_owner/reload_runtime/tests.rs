use super::*;

#[test]
fn attach_continuity_requires_tc_filter_text_for_non_native_fallback() {
    let options = ProductionRuntimeOwnerOptions::default();
    let report = attach_continuity_value(&options, false);
    assert_eq!(report["status"].as_str(), Some("fail"));
    assert_eq!(report["tc_filter_text_required"].as_bool(), Some(true));
    assert_eq!(report["native_link_backend"].as_bool(), Some(false));
    assert_eq!(
        report["post_reload_active_tcp_required"].as_bool(),
        Some(false)
    );
}

#[cfg(feature = "native-ebpf")]
#[test]
fn attach_continuity_defers_native_backend_visibility_to_active_tcp() {
    let options = ProductionRuntimeOwnerOptions {
        native_ebpf_requested: true,
        native_ebpf_backend: AttachBackend::Auto,
        native_ebpf_local_admission: true,
        ..ProductionRuntimeOwnerOptions::default()
    };
    let report = attach_continuity_value(&options, false);
    assert_eq!(report["status"].as_str(), Some("pass"));
    assert_eq!(report["tc_filter_text_required"].as_bool(), Some(false));
    assert_eq!(report["native_link_backend"].as_bool(), Some(true));
    assert!(matches!(
        report["selected_backend"].as_str(),
        Some("tc_netlink" | "tcx")
    ));
    assert_eq!(
        report["post_reload_active_tcp_required"].as_bool(),
        Some(true)
    );
}

#[test]
fn reload_diff_keeps_equal_plan_fully_reusable() {
    let before = reference_reload_plan_snapshot();
    let diff = reload_diff_value(&before, &before);

    assert_eq!(diff["configCompatible"].as_bool(), Some(true));
    assert_eq!(diff["dnsCompatible"].as_bool(), Some(true));
    assert_eq!(diff["routingCompatible"].as_bool(), Some(true));
    assert_eq!(
        diff["unchangedGroupCount"].as_u64(),
        Some(before.groups.len() as u64)
    );
    assert_eq!(
        diff["unchangedNodeCount"].as_u64(),
        Some(before.nodes.len() as u64)
    );
    assert_eq!(
        diff["unchangedProxyGraphCount"].as_u64(),
        Some(before.proxy_graph.len() as u64)
    );
    assert_eq!(diff["changedNodeCount"].as_u64(), Some(0));
    assert_eq!(diff["changedProxyGraphCount"].as_u64(), Some(0));
}

#[test]
fn reload_diff_rebuilds_only_changed_node_graph() {
    let before = reference_reload_plan_snapshot();
    let changed = changed_node_reload_plan_snapshot();
    let contract = reload_diff_contract_value(&before, &changed);
    let reuse = reload_state_reuse_value(&contract);
    let diff = &contract["singleNodeChange"];

    assert_eq!(contract["status"].as_str(), Some("pass"));
    assert_eq!(diff["unchangedGroupCount"].as_u64(), Some(1));
    assert_eq!(diff["changedNodeCount"].as_u64(), Some(1));
    assert_eq!(diff["changedProxyGraphCount"].as_u64(), Some(1));
    assert_eq!(diff["addedNodeCount"].as_u64(), Some(0));
    assert_eq!(diff["removedNodeCount"].as_u64(), Some(0));
    assert_eq!(reuse["status"].as_str(), Some("pass"));
    assert_eq!(reuse["dnsCacheReuse"].as_str(), Some("compatible"));
    assert_eq!(reuse["routingMapUpdate"].as_str(), Some("diff"));
}
