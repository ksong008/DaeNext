use super::*;

#[test]
pub(crate) fn create_group_rejects_unsupported_policy_before_persisting() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/groups".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"name":"bad","policy":"fastest","policyParams":[]}"#.to_vec(),
    };

    let response = create_group(&state, &request);
    assert_eq!(response.status, 400);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("unsupported group policy"),
        "{body}"
    );
    let conn = open_state_connection(&state).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM groups", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn update_group_rejects_unsupported_policy_without_mutating_existing_group() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    let group_name = "policy_guard_group";
    conn.execute(
        "INSERT INTO groups(id, name, policy, version) VALUES(9, ?1, ?2, 3)",
        params![group_name, GROUP_POLICY_FIXED],
    )
    .unwrap();
    let request = HttpRequest {
        method: "PUT".to_owned(),
        path: "/api/groups/9".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"policy":"fastest","policyParams":[]}"#.to_vec(),
    };

    let response = update_group(&state, &request, 9);
    assert_eq!(response.status, 400);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("unsupported group policy"),
        "{body}"
    );
    let (policy, version): (String, i64) = conn
        .query_row(
            "SELECT policy, version FROM groups WHERE id = 9",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(policy, GROUP_POLICY_FIXED);
    assert_eq!(version, 3);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn create_group_rejects_fixed_group_with_multiple_nodes_without_persisting() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    let group_name = "single_node_group";
    insert_config_node(&conn, 1, "node-a", "http://127.0.0.1:9/node-a#node-a", None);
    insert_config_node(&conn, 2, "node-b", "http://127.0.0.2:9/node-b#node-b", None);
    drop(conn);
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/groups".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&json!({
            "name": group_name,
            "policy": GROUP_POLICY_FIXED,
            "nodeIds": [1, 2],
            "policyParams": []
        }))
        .unwrap(),
    };

    let response = create_group(&state, &request);
    assert_eq!(response.status, 400);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("fixed group can match only one node"),
        "{body}"
    );
    let conn = open_state_connection(&state).unwrap();
    let group_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM groups WHERE name = ?1",
            params![group_name],
            |row| row.get(0),
        )
        .unwrap();
    let binding_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM group_nodes", [], |row| row.get(0))
        .unwrap();
    assert_eq!(group_count, 0);
    assert_eq!(binding_count, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn update_group_nodes_rejects_second_node_for_fixed_group_without_mutating() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    let group_name = "node_binding_group";
    insert_config_node(&conn, 1, "node-a", "http://127.0.0.1:9/node-a#node-a", None);
    insert_config_node(&conn, 2, "node-b", "http://127.0.0.2:9/node-b#node-b", None);
    conn.execute(
        "INSERT INTO groups(id, name, policy, version) VALUES(9, ?1, ?2, 3)",
        params![group_name, GROUP_POLICY_FIXED],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO group_nodes(group_id, node_id) VALUES(9, 1)",
        [],
    )
    .unwrap();
    drop(conn);
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/groups/9/nodes".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"nodeIds":[2]}"#.to_vec(),
    };

    let response = update_group_nodes(&state, &request, 9, true);
    assert_eq!(response.status, 400);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("fixed group can match only one node"),
        "{body}"
    );
    let conn = open_state_connection(&state).unwrap();
    let node_ids = conn
        .prepare("SELECT node_id FROM group_nodes WHERE group_id = 9 ORDER BY node_id")
        .unwrap()
        .query_map([], |row| row.get::<_, i64>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let version: i64 = conn
        .query_row("SELECT version FROM groups WHERE id = 9", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(node_ids, vec![1]);
    assert_eq!(version, 3);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn replace_group_nodes_commits_fixed_selection_atomically_once() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    insert_config_node(&conn, 1, "node-a", "http://127.0.0.1:9/node-a#node-a", None);
    insert_config_node(&conn, 2, "node-b", "http://127.0.0.2:9/node-b#node-b", None);
    conn.execute(
        "INSERT INTO groups(id, name, policy, version) VALUES(9, 'atomic', ?1, 3)",
        params![GROUP_POLICY_FIXED],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO group_nodes(group_id, node_id) VALUES(9, 1)",
        [],
    )
    .unwrap();
    drop(conn);
    let request = HttpRequest {
        method: "PUT".to_owned(),
        path: "/api/groups/9/nodes".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"nodeIds":[2],"expectedVersion":3}"#.to_vec(),
    };

    let response = replace_group_nodes(&state, &request, 9);
    assert_eq!(response.status, 200);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(body["version"], 4);
    assert_eq!(body["nodes"][0]["id"], 2);
    let conn = open_state_connection(&state).unwrap();
    let node_ids = conn
        .prepare("SELECT node_id FROM group_nodes WHERE group_id = 9 ORDER BY node_id")
        .unwrap()
        .query_map([], |row| row.get::<_, i64>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(node_ids, vec![2]);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn replace_group_nodes_rolls_back_invalid_or_stale_selection() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    insert_config_node(&conn, 1, "node-a", "http://127.0.0.1:9/node-a#node-a", None);
    conn.execute(
        "INSERT INTO groups(id, name, policy, version) VALUES(9, 'atomic', ?1, 3)",
        params![GROUP_POLICY_FIXED],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO group_nodes(group_id, node_id) VALUES(9, 1)",
        [],
    )
    .unwrap();
    drop(conn);

    for (expected_version, node_id, expected_status) in [(2, 1, 409), (3, 999, 400)] {
        let request = HttpRequest {
            method: "PUT".to_owned(),
            path: "/api/groups/9/nodes".to_owned(),
            query: HashMap::new(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&json!({
                "nodeIds": [node_id],
                "expectedVersion": expected_version,
            }))
            .unwrap(),
        };
        assert_eq!(
            replace_group_nodes(&state, &request, 9).status,
            expected_status
        );
    }

    let conn = open_state_connection(&state).unwrap();
    let node_id: i64 = conn
        .query_row(
            "SELECT node_id FROM group_nodes WHERE group_id = 9",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let version: i64 = conn
        .query_row("SELECT version FROM groups WHERE id = 9", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(node_id, 1);
    assert_eq!(version, 3);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn update_group_subscriptions_rejects_multi_match_for_fixed_group_without_mutating() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    let group_name = "subscription_binding_group";
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, status, info, tag)
                VALUES(7, 'now', 'https://subscription.invalid/list', 'fetched', '', 'sub-a')",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO groups(id, name, policy, version) VALUES(9, ?1, ?2, 3)",
        params![group_name, GROUP_POLICY_FIXED],
    )
    .unwrap();
    replace_subscription_nodes(
        &conn,
        7,
        &[
            "http://127.0.0.1:9/candidate-a#candidate-a".to_owned(),
            "http://127.0.0.2:9/candidate-b#candidate-b".to_owned(),
        ],
    )
    .unwrap();
    drop(conn);
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/groups/9/subscriptions".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"subscriptionIds":[7]}"#.to_vec(),
    };

    let response = update_group_subscriptions(&state, &request, 9, true);
    assert_eq!(response.status, 400);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("fixed group can match only one node"),
        "{body}"
    );
    let conn = open_state_connection(&state).unwrap();
    let binding_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM group_subscriptions WHERE group_id = 9",
            [],
            |row| row.get(0),
        )
        .unwrap();
    let version: i64 = conn
        .query_row("SELECT version FROM groups WHERE id = 9", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(binding_count, 0);
    assert_eq!(version, 3);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn update_group_rejects_fixed_policy_for_multi_node_group_without_partial_update() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    let group_name = "policy_update_group";
    insert_config_node(&conn, 1, "node-a", "http://127.0.0.1:9/node-a#node-a", None);
    insert_config_node(&conn, 2, "node-b", "http://127.0.0.2:9/node-b#node-b", None);
    conn.execute(
        "INSERT INTO groups(id, name, policy, version) VALUES(9, ?1, ?2, 2)",
        params![group_name, DEFAULT_PRODUCT_GROUP_POLICY],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO group_nodes(group_id, node_id) VALUES(9, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO group_nodes(group_id, node_id) VALUES(9, 2)",
        [],
    )
    .unwrap();
    drop(conn);
    let request = HttpRequest {
        method: "PUT".to_owned(),
        path: "/api/groups/9".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&json!({
            "name": "renamed",
            "policy": GROUP_POLICY_FIXED,
            "policyParams": [{"key": "", "val": "1"}]
        }))
        .unwrap(),
    };

    let response = update_group(&state, &request, 9);
    assert_eq!(response.status, 400);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("fixed group can match only one node"),
        "{body}"
    );
    let conn = open_state_connection(&state).unwrap();
    let (name, policy, version): (String, String, i64) = conn
        .query_row(
            "SELECT name, policy, version FROM groups WHERE id = 9",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    let policy_param_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM group_policy_params WHERE group_id = 9",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(name, group_name);
    assert_eq!(policy, DEFAULT_PRODUCT_GROUP_POLICY);
    assert_eq!(version, 2);
    assert_eq!(policy_param_count, 0);
    fs::remove_dir_all(dir).unwrap();
}
