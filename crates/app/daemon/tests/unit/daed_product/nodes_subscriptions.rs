use super::*;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

fn snapshot_selected_runtime_resources(state: &Path) {
    let conn = open_state_connection(state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO configs(id, name, global, selected, version)
                VALUES(1, 'global', 'global {}', 1, 1);
            INSERT INTO dns(id, name, dns, selected, version)
                VALUES(1, 'dns', 'dns {}', 1, 1);
            INSERT INTO routings(id, name, routing, selected, version)
                VALUES(1, 'routing', 'routing { fallback: direct }', 1, 1);
        "#,
    )
    .unwrap();
    drop(conn);
    materialize_runtime(state, None, false).unwrap();
}

#[test]
pub(crate) fn node_lists_keep_manual_subscription_and_runtime_scopes_separate() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, status, info, tag)
             VALUES(7, 'now', 'https://subscription.invalid/list', 'fetched', '', 'sub-a')",
        [],
    )
    .unwrap();
    insert_config_node(
        &conn,
        1,
        "manual_node",
        "http://127.0.0.1:9/manual-node#manual-node",
        None,
    );
    replace_subscription_nodes(
        &conn,
        7,
        &["http://127.0.0.1:9/subscription-node#subscription-node".to_owned()],
    )
    .unwrap();

    let manual = list_nodes_value(&state, None).unwrap();
    assert_eq!(manual["totalCount"], json!(1));
    assert_eq!(manual["items"][0]["name"], json!("manual_node"));

    let subscription = list_nodes_value(&state, Some(7)).unwrap();
    assert_eq!(subscription["totalCount"], json!(1));
    assert_eq!(subscription["items"][0]["name"], json!("subscription-node"));
    let subscription_node_id = subscription["items"][0]["id"].as_i64().unwrap();
    assert_eq!(
        subscription["items"][0]["runtimeTag"],
        json!(RuntimeNodeTag::from_node_id(subscription_node_id).into_string())
    );

    let runtime = list_all_nodes_value(&state).unwrap();
    assert_eq!(runtime["totalCount"], json!(2));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn subscription_refresh_keeps_unbound_node_changes_out_of_active_runtime() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    fs::create_dir_all(dir.join("subs")).unwrap();
    let subscription_file = dir.join("subs/list.txt");
    fs::write(
        &subscription_file,
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.1:443?security=tls&type=tcp&sni=example.com#DMIT-HKT1\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&subscription_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO configs(id, name, global, selected, version)
                VALUES(1, 'global', 'global {}', 1, 1);
            INSERT INTO dns(id, name, dns, selected, version)
                VALUES(1, 'dns', 'dns {}', 1, 1);
            INSERT INTO routings(id, name, routing, selected, version)
                VALUES(1, 'routing', 'routing { fallback: direct }', 1, 1);
            INSERT INTO subscriptions(id, updated_at, link, status, info, tag)
                VALUES(7, 'now', 'file://subs/list.txt', 'pending', '', 'sub-a');
        "#,
    )
    .unwrap();
    drop(conn);
    materialize_runtime(&state, None, false).unwrap();
    let conn = open_state_connection(&state).unwrap();
    assert!(!runtime_modified(&conn, true).unwrap());
    drop(conn);

    let control_runtime = product_test_control_runtime();
    let report = refresh_subscription_from_remote(&control_runtime, &state, &dir, 7).unwrap();
    assert_eq!(report["runtimeInputChanged"], json!(true));
    let conn = open_state_connection(&state).unwrap();
    assert!(!runtime_modified(&conn, true).unwrap());
    drop(conn);

    materialize_runtime(&state, None, false).unwrap();
    let conn = open_state_connection(&state).unwrap();
    assert!(!runtime_modified(&conn, true).unwrap());
    drop(conn);
    let report = refresh_subscription_from_remote(&control_runtime, &state, &dir, 7).unwrap();
    assert_eq!(report["runtimeInputChanged"], json!(false));
    let conn = open_state_connection(&state).unwrap();
    assert!(!runtime_modified(&conn, true).unwrap());

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn group_subscription_bindings_apply_name_regex_to_matched_nodes() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO subscriptions(id, updated_at, link, status, info, tag)
                VALUES(7, 'now', 'https://subscription.invalid/list', 'fetched', '', 'sub-a');
            INSERT INTO groups(id, name, policy, version)
                VALUES(9, 'resource_group', 'random', 1);
            INSERT INTO group_subscriptions(group_id, subscription_id, name_filter_regex)
                VALUES(9, 7, 'candidate-alpha');
            "#,
    )
    .unwrap();
    replace_subscription_nodes(
        &conn,
        7,
        &[
            "http://127.0.0.1:9/candidate-alpha#candidate-alpha".to_owned(),
            "http://127.0.0.1:9/candidate-beta#candidate-beta".to_owned(),
        ],
    )
    .unwrap();

    let group = get_group_value(&state, 9).unwrap().unwrap();
    assert_eq!(group["subscriptions"][0]["matchedCount"], json!(1));
    assert_eq!(
        group["subscriptions"][0]["matchedNodes"][0]["name"],
        json!("candidate-alpha")
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn group_subscription_filter_preview_uses_rust_regex_and_bounds_samples() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, status, info, tag)
         VALUES(7, 'now', 'https://subscription.invalid/list', 'fetched', '', 'sub-a')",
        [],
    )
    .unwrap();
    let links = (0..GROUP_SUBSCRIPTION_FILTER_PREVIEW_PER_SUBSCRIPTION_SAMPLE_LIMIT + 3)
        .map(|index| format!("http://127.0.0.1:9/alpha-{index}#Alpha-{index}"))
        .chain(std::iter::once("http://127.0.0.1:9/beta#Beta".to_owned()))
        .collect::<Vec<_>>();
    replace_subscription_nodes(&conn, 7, &links).unwrap();
    drop(conn);

    let preview =
        group_subscription_filter_preview_value(&state, &[7, 7], Some("(?i)^alpha")).unwrap();
    assert_eq!(preview["items"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        preview["matchedCount"],
        json!(GROUP_SUBSCRIPTION_FILTER_PREVIEW_PER_SUBSCRIPTION_SAMPLE_LIMIT + 3)
    );
    assert_eq!(
        preview["items"][0]["sampleMatchedNodes"]
            .as_array()
            .map(Vec::len),
        Some(GROUP_SUBSCRIPTION_FILTER_PREVIEW_PER_SUBSCRIPTION_SAMPLE_LIMIT)
    );
    assert_eq!(preview["items"][0]["sampleTruncated"], json!(true));
    assert!(
        preview["items"][0]["sampleMatchedNodes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|node| node["name"].as_str().unwrap().starts_with("Alpha-"))
    );

    let err = group_subscription_filter_preview_value(&state, &[7], Some("(?=alpha)")).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let conn = open_state_connection(&state).unwrap();
    for subscription_id in 8_i64..=15 {
        conn.execute(
            "INSERT INTO subscriptions(id, updated_at, link, status, info, tag)
             VALUES(?1, 'now', ?2, 'fetched', '', ?3)",
            params![
                subscription_id,
                format!("https://subscription.invalid/{subscription_id}"),
                format!("sub-{subscription_id}")
            ],
        )
        .unwrap();
        let links = (0..GROUP_SUBSCRIPTION_FILTER_PREVIEW_PER_SUBSCRIPTION_SAMPLE_LIMIT + 1)
            .map(|index| {
                format!(
                    "http://127.0.0.1:9/{subscription_id}-{index}#node-{subscription_id}-{index}"
                )
            })
            .collect::<Vec<_>>();
        replace_subscription_nodes(&conn, subscription_id, &links).unwrap();
    }
    drop(conn);
    let subscription_ids = (7_i64..=15).collect::<Vec<_>>();
    let preview = group_subscription_filter_preview_value(&state, &subscription_ids, None).unwrap();
    let sampled_count = preview["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["sampleMatchedNodes"].as_array().unwrap().len())
        .sum::<usize>();
    assert_eq!(
        sampled_count,
        GROUP_SUBSCRIPTION_FILTER_PREVIEW_TOTAL_SAMPLE_LIMIT
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn group_summary_avoids_full_node_and_matched_node_expansion() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO subscriptions(id, updated_at, link, status, info, tag)
                VALUES(7, 'now', 'https://subscription.invalid/list', 'fetched', '', 'sub-a');
            INSERT INTO subscriptions(id, updated_at, link, status, info, tag)
                VALUES(8, 'now', 'https://subscription.invalid/selected', 'fetched', '', 'sub-b');
            INSERT INTO groups(id, name, policy, version)
                VALUES(9, 'resource_group', 'random', 2);
            INSERT INTO group_subscriptions(group_id, subscription_id, name_filter_regex)
                VALUES(9, 7, 'candidate');
            INSERT INTO group_subscriptions(group_id, subscription_id, name_filter_regex)
                VALUES(9, 8, 'selected');
            INSERT INTO group_policy_params(group_id, key, value)
                VALUES(9, 'filter', 'candidate');
            "#,
    )
    .unwrap();
    replace_subscription_nodes(
        &conn,
        7,
        &[
            "http://127.0.0.1:9/candidate-alpha#candidate-alpha".to_owned(),
            "http://127.0.0.1:9/candidate-beta#candidate-beta".to_owned(),
            "http://127.0.0.1:9/candidate-gamma#candidate-gamma".to_owned(),
            "http://127.0.0.1:9/candidate-delta#candidate-delta".to_owned(),
            "http://127.0.0.1:9/candidate-epsilon#candidate-epsilon".to_owned(),
            "http://127.0.0.1:9/candidate-zeta#candidate-zeta".to_owned(),
            "http://127.0.0.1:9/candidate-eta#candidate-eta".to_owned(),
            "http://127.0.0.1:9/ignored#ignored".to_owned(),
        ],
    )
    .unwrap();
    replace_subscription_nodes(
        &conn,
        8,
        &[
            "http://127.0.0.1:9/selected-alpha#selected-alpha".to_owned(),
            "http://127.0.0.1:9/ignored-alpha#ignored-alpha".to_owned(),
            "http://127.0.0.1:9/selected-beta#selected-beta".to_owned(),
        ],
    )
    .unwrap();
    let selected_beta_id: i64 = conn
        .query_row(
            "SELECT id FROM nodes WHERE name = ?1",
            params!["selected-beta"],
            |row| row.get(0),
        )
        .unwrap();
    conn.execute(
        "INSERT INTO node_latency_results(node_id, latency_ms, alive, tested_at, message, updated_at)
         VALUES(?1, 7, 1, 'now', '7ms', 'now')",
        params![selected_beta_id],
    )
    .unwrap();
    conn.execute("INSERT INTO node_latency_dimensions(node_id,target,family,probe_type,latency_ms,alive,tested_at)
        VALUES(?1,'fixture','ipv4','tcp',7,1,'now')",params![selected_beta_id]).unwrap();
    for (index, name) in [
        "manual-alpha",
        "manual-beta",
        "manual-gamma",
        "manual-delta",
        "manual-epsilon",
        "manual-zeta",
    ]
    .into_iter()
    .enumerate()
    {
        let node_id = 30 + i64::try_from(index).unwrap();
        insert_config_node(
            &conn,
            node_id,
            name,
            &format!("http://127.0.0.1:9/{name}#{name}"),
            None,
        );
        conn.execute(
            "INSERT INTO group_nodes(group_id, node_id) VALUES(9, ?1)",
            params![node_id],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO group_nodes(group_id, node_id) VALUES(9, ?1)",
        params![999_999_i64],
    )
    .unwrap();
    drop(conn);

    let summary = list_group_summaries_value(&state).unwrap();
    let group = &summary["items"][0];
    assert_eq!(group["id"], json!(9));
    assert_eq!(group["nodeCount"], json!(6));
    assert_eq!(group["subscriptionCount"], json!(2));
    assert_eq!(group["firstNode"]["name"], json!("manual-alpha"));
    assert_eq!(group["materializedCandidateCount"], json!(15));
    assert_eq!(group["currentNode"]["name"], json!("selected-beta"));
    assert_eq!(group["bestNode"]["name"], json!("selected-beta"));
    assert_eq!(
        group["sampleMaterializedCandidates"]
            .as_array()
            .map(Vec::len),
        Some(5),
        "{group}"
    );
    assert_eq!(
        group["sampleMaterializedCandidates"][0]["name"],
        json!("manual-alpha")
    );
    assert_eq!(
        group["sampleNodes"].as_array().map(Vec::len),
        Some(5),
        "{group}"
    );
    assert_eq!(group["sampleNodes"][0]["name"], json!("manual-alpha"));
    assert_eq!(group["sampleNodes"][4]["name"], json!("manual-epsilon"));
    assert_eq!(group["subscriptions"].as_array().map(Vec::len), Some(2));
    assert_eq!(group["subscriptions"][0]["matchedCount"], json!(7));
    assert_eq!(
        group["subscriptions"][0]["sampleMatchedNodes"]
            .as_array()
            .map(Vec::len),
        Some(5)
    );
    assert_eq!(group["subscriptions"][1]["matchedCount"], json!(2));
    assert_eq!(
        group["subscriptions"][1]["sampleMatchedNodes"][0]["name"],
        json!("selected-alpha")
    );
    assert_eq!(
        group["subscriptions"][1]["sampleMatchedNodes"][1]["name"],
        json!("selected-beta")
    );
    assert!(group.get("nodes").is_none(), "{group}");
    assert!(group.get("firstSubscription").is_none(), "{group}");
    assert!(
        group["subscriptions"][0].get("matchedNodes").is_none(),
        "{group}"
    );

    let full = list_groups_value(&state).unwrap();
    assert_eq!(
        full["items"][0]["subscriptions"][0]["matchedNodes"][0]["name"],
        json!("candidate-alpha")
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn group_summary_merges_runtime_selector_snapshot() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    let group_name = "runtime-group";
    let node_a_link = "http://127.0.0.1:9/node-a#node-a";
    let node_b_link = "http://127.0.0.2:9/node-b#node-b";
    insert_config_node(&conn, 1, "node-a", node_a_link, None);
    insert_config_node(&conn, 2, "node-b", node_b_link, None);
    conn.execute(
        "INSERT INTO groups(id, name, policy, version) VALUES(9, ?1, ?2, 1)",
        params![group_name, GROUP_POLICY_MIN],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO group_nodes(group_id, node_id) VALUES(9, 1), (9, 2)",
        [],
    )
    .unwrap();
    drop(conn);

    let mut runtime_selectors = BTreeMap::new();
    runtime_selectors.insert(
        group_name.to_owned(),
        json!({
            "group": group_name,
            "policy": GROUP_POLICY_MIN,
            "selectedNodeTag": "node-b-renamed",
            "selectedLinkHash": runtime_link_hash(node_b_link),
            "selectedNetworkType": "tcp4",
            "selectedLatencyMs": 17,
            "selectionSource": "min-runtime-selector",
            "aliveCandidateCount": 2,
        }),
    );

    let summary =
        list_group_summaries_value_with_runtime_selection(&state, &runtime_selectors).unwrap();
    let group = &summary["items"][0];

    assert_eq!(group["runtimeSelectedNode"]["name"], json!("node-b"));
    assert_eq!(group["runtimeSelectedNetworkType"], json!("tcp4"));
    assert_eq!(group["runtimeSelectedLatencyMs"], json!(17));
    assert_eq!(
        group["runtimeSelectionSource"],
        json!("min-runtime-selector")
    );
    assert_eq!(group["runtimeAliveCandidateCount"], json!(2));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn state_schema_removes_dangling_group_and_latency_references() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO group_nodes(group_id, node_id) VALUES(777, 888);
            INSERT INTO group_subscriptions(group_id, subscription_id) VALUES(777, 999);
            INSERT INTO node_latency_results(node_id, latency_ms, alive, tested_at, message, updated_at)
                VALUES(888, 10, 1, 'now', 'ok', 'now');
            "#,
    )
    .unwrap();
    drop(conn);

    let conn = open_state_connection(&state).unwrap();
    apply_state_schema(&conn).unwrap();
    for table in ["group_nodes", "group_subscriptions", "node_latency_results"] {
        let sql = format!("SELECT COUNT(*) FROM {table}");
        let count: i64 = conn.query_row(&sql, [], |row| row.get(0)).unwrap();
        assert_eq!(count, 0, "{table}");
    }
    fs::remove_dir_all(dir).unwrap();
}

#[path = "nodes_subscriptions/fetch.rs"]
mod fetch;
#[path = "nodes_subscriptions/groups.rs"]
mod groups;
#[path = "nodes_subscriptions/nodes.rs"]
mod nodes;
#[path = "nodes_subscriptions/refresh.rs"]
mod refresh;
#[path = "nodes_subscriptions/subscriptions.rs"]
mod subscriptions;
