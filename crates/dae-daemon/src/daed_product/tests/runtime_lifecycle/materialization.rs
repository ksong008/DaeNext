use super::*;

#[test]
pub(crate) fn runtime_modified_matches_running_resource_snapshot() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO configs(id, name, global, selected, version)
                VALUES(1, 'global', 'global {}', 1, 1);
            INSERT INTO dns(id, name, dns, selected, version)
                VALUES(1, 'dns', 'dns {}', 1, 1);
            INSERT INTO routings(id, name, routing, selected, version)
                VALUES(1, 'routing', 'routing { fallback: egress }', 1, 1);
            INSERT INTO groups(id, name, policy, version)
                VALUES(1, 'egress', 'random', 1);
            INSERT INTO systems(
                running,
                running_config_version,
                running_dns_version,
                running_routing_version,
                running_group_version_sum,
                running_group_ids,
                running_config_id,
                running_dns_id,
                running_routing_id
            )
                VALUES(1, 1, 1, 1, 1, '1', 1, 1, 1);
            "#,
    )
    .unwrap();

    assert!(!runtime_modified(&conn, false).unwrap());
    assert!(!runtime_modified(&conn, true).unwrap());

    conn.execute("UPDATE configs SET version = version + 1 WHERE id = 1", [])
        .unwrap();
    assert!(runtime_modified(&conn, true).unwrap());

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn runtime_modified_tracks_geodata_without_treating_broad_input_as_active() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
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
    insert_config_node(
        &conn,
        1,
        "resource_node",
        "socks://127.0.0.1:1080#resource_node",
        None,
    );
    conn.execute(
        "INSERT INTO group_nodes(group_id, node_id) VALUES(1, 1)",
        [],
    )
    .unwrap();
    drop(conn);

    materialize_runtime(&state, None, false).unwrap();
    let conn = open_state_connection(&state).unwrap();
    assert!(!runtime_modified(&conn, true).unwrap());
    drop(conn);

    bump_runtime_external_input_version(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    assert!(!runtime_modified(&conn, true).unwrap());
    bump_runtime_geodata_input_version_with_connection(&conn).unwrap();
    assert!(runtime_modified(&conn, true).unwrap());
    drop(conn);

    materialize_runtime(&state, None, false).unwrap();
    let conn = open_state_connection(&state).unwrap();
    assert!(!runtime_modified(&conn, true).unwrap());

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn runtime_materialization_tracks_only_active_routing_dependencies() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO configs(id, name, global, selected, version)
                VALUES(1, 'global', 'global {}', 1, 1);
            INSERT INTO dns(id, name, dns, selected, version)
                VALUES(1, 'dns', 'dns {}', 1, 1);
            INSERT INTO routings(id, name, routing, selected, version)
                VALUES(1, 'routing', 'routing { fallback: active_group }', 1, 1);
            INSERT INTO groups(id, name, policy, version)
                VALUES(1, 'active_group', 'random', 1),
                      (2, 'unused_group', 'random', 1);
        "#,
    )
    .unwrap();
    insert_config_node(
        &conn,
        1,
        "active-node",
        "socks://127.0.0.1:1080#active-node",
        None,
    );
    insert_config_node(
        &conn,
        2,
        "unused-node",
        "socks://127.0.0.2:1080#unused-node",
        None,
    );
    conn.execute_batch(
        "INSERT INTO group_nodes(group_id, node_id) VALUES(1, 1);\
         INSERT INTO group_nodes(group_id, node_id) VALUES(2, 2);",
    )
    .unwrap();
    drop(conn);

    let initial = prepare_runtime_materialization_plan(&state).unwrap();
    assert_eq!(initial.group_count, 1);
    assert_eq!(initial.node_count, 1);
    assert!(initial.content.contains("socks://127.0.0.1:1080"));
    assert!(!initial.content.contains("socks://127.0.0.2:1080"));
    assert!(initial.content.contains("active_group"));
    assert!(!initial.content.contains("unused_group"));

    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "UPDATE nodes SET link = 'socks://127.0.0.3:1080#unused-node' WHERE id = 2",
        [],
    )
    .unwrap();
    drop(conn);
    let unused_changed = prepare_runtime_materialization_plan(&state).unwrap();
    assert_eq!(
        unused_changed.active_fingerprint,
        initial.active_fingerprint
    );

    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "UPDATE nodes SET link = 'socks://127.0.0.4:1080#active-node' WHERE id = 1",
        [],
    )
    .unwrap();
    drop(conn);
    let active_changed = prepare_runtime_materialization_plan(&state).unwrap();
    assert_ne!(
        active_changed.active_fingerprint,
        initial.active_fingerprint
    );

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn active_fingerprint_ignores_subscription_metadata_and_unmatched_nodes() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO configs(id, name, global, selected, version)
                VALUES(1, 'global', 'global {}', 1, 1);
            INSERT INTO dns(id, name, dns, selected, version)
                VALUES(1, 'dns', 'dns {}', 1, 1);
            INSERT INTO routings(id, name, routing, selected, version)
                VALUES(1, 'routing', 'routing { fallback: active_group }', 1, 1);
            INSERT INTO groups(id, name, policy, version)
                VALUES(1, 'active_group', 'random', 1);
            INSERT INTO subscriptions(id, updated_at, link, status, info, tag)
                VALUES(7, 'before', 'https://source.invalid/one', 'fetched', '', 'source');
            INSERT INTO group_subscriptions(group_id, subscription_id, name_filter_regex)
                VALUES(1, 7, '^keep');
        "#,
    )
    .unwrap();
    insert_config_node(
        &conn,
        1,
        "keep-node",
        "socks://127.0.0.1:1080#keep-node",
        Some(7),
    );
    insert_config_node(
        &conn,
        2,
        "drop-node",
        "socks://127.0.0.2:1080#drop-node",
        Some(7),
    );
    drop(conn);

    let initial = prepare_runtime_materialization_plan(&state).unwrap();
    assert_eq!(initial.node_count, 1);
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            UPDATE subscriptions
               SET updated_at = 'after', link = 'https://source.invalid/two',
                   status = 'updated', info = 'metadata', tag = 'renamed'
             WHERE id = 7;
            UPDATE nodes SET link = 'socks://127.0.0.3:1080#drop-node' WHERE id = 2;
        "#,
    )
    .unwrap();
    drop(conn);
    let metadata_changed = prepare_runtime_materialization_plan(&state).unwrap();
    assert_eq!(
        metadata_changed.active_fingerprint,
        initial.active_fingerprint
    );

    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "UPDATE nodes SET link = 'socks://127.0.0.4:1080#keep-node' WHERE id = 1",
        [],
    )
    .unwrap();
    drop(conn);
    let matched_changed = prepare_runtime_materialization_plan(&state).unwrap();
    assert_ne!(
        matched_changed.active_fingerprint,
        initial.active_fingerprint
    );

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn runtime_materialization_plan_apply_uses_prepared_snapshot() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO configs(id, name, global, selected, version)
                VALUES(1, 'global', 'global { log_level: info }', 1, 1);
            INSERT INTO dns(id, name, dns, selected, version)
                VALUES(1, 'dns', 'dns {}', 1, 1);
            INSERT INTO routings(id, name, routing, selected, version)
                VALUES(1, 'routing', 'routing { fallback: direct }', 1, 1);
        "#,
    )
    .unwrap();
    drop(conn);

    let plan = prepare_runtime_materialization_plan(&state).unwrap();
    let prepared_content = plan.content.clone();
    let conn = open_state_connection(&state).unwrap();
    conn.execute(
        "UPDATE configs SET global = 'global { log_level: debug }', version = 2 WHERE id = 1",
        [],
    )
    .unwrap();
    drop(conn);

    let report = apply_runtime_materialization_plan(&state, Some(&dir), &plan).unwrap();
    let generated_path = report["path"].as_str().unwrap();
    assert_eq!(
        fs::read_to_string(generated_path).unwrap(),
        prepared_content
    );
    let conn = open_state_connection(&state).unwrap();
    let running = running_runtime_state(&conn).unwrap().unwrap();
    assert_eq!(running.config_version, 1);
    assert!(runtime_modified(&conn, true).unwrap());

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn validate_runtime_checks_generated_config_without_applying_it() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO configs(id, name, global, selected, version)
                VALUES(1, 'global', 'global { log_level: info }', 1, 1);
            INSERT INTO dns(id, name, dns, selected, version)
                VALUES(1, 'dns', 'dns {}', 1, 1);
            INSERT INTO routings(id, name, routing, selected, version)
                VALUES(1, 'routing', 'routing { fallback: direct }', 1, 1);
        "#,
    )
    .unwrap();
    drop(conn);

    let report = validate_product_config_path(&dir, true).unwrap();
    assert_eq!(report["runtimeValidation"]["contentIncluded"], json!(false));
    assert_eq!(
        report["runtimeValidation"]["selected"]["configId"],
        json!(1)
    );
    assert!(!dir.join("runtime").join("generated.dae").exists());
    assert!(
        running_runtime_state(&open_state_connection(&state).unwrap())
            .unwrap()
            .is_none()
    );

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn running_bundle_import_marks_existing_selected_resources_modified() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        r#"
            INSERT INTO configs(id, name, global, selected, version)
                VALUES(1, 'global', 'global {}', 1, 0);
            INSERT INTO dns(id, name, dns, selected, version)
                VALUES(1, 'dns', 'dns {}', 1, 0);
            INSERT INTO routings(id, name, routing, selected, version)
                VALUES(1, 'routing', 'routing { fallback: egress }', 1, 0);
            INSERT INTO groups(id, name, policy, version)
                VALUES(1, 'egress', 'random', 0);
            INSERT INTO users(id, username, password_hash, jwt_secret, json_storage)
                VALUES(1, 'tester', '', '', '{}');
        "#,
    )
    .unwrap();
    insert_config_node(
        &conn,
        1,
        "resource_node",
        "socks://127.0.0.1:1080#resource_node",
        None,
    );
    conn.execute(
        "INSERT INTO group_nodes(group_id, node_id) VALUES(1, 1)",
        [],
    )
    .unwrap();
    drop(conn);

    materialize_runtime(&state, None, false).unwrap();
    let conn = open_state_connection(&state).unwrap();
    assert!(!runtime_modified(&conn, true).unwrap());
    drop(conn);

    let user = UserRecord::new(
        1,
        "tester".to_owned(),
        String::new(),
        String::new(),
        "{}".to_owned(),
        None,
        None,
    );
    let bundle = json!({
        "schemaVersion": 1,
        "mode": "rule",
        "selected": {
            "configId": 1,
            "dnsId": 1,
            "routingId": 1
        },
        "configs": [{
            "id": 1,
            "name": "global",
            "global": "global { log_level: error }"
        }],
        "dnss": [{
            "id": 1,
            "name": "dns",
            "dns": "dns {}"
        }],
        "routings": [{
            "id": 1,
            "name": "routing",
            "routing": "routing { fallback: egress }"
        }],
        "subscriptions": [],
        "nodes": [config_node_value(1, "resource_node", "socks://127.0.0.1:1080#resource_node")],
        "groups": [{
            "id": 1,
            "name": "egress",
            "policy": "random",
            "policyParams": [],
            "nodeIds": [1],
            "subscriptionBindings": []
        }]
    });

    let outcome = import_bundle(&state, &dir, &bundle, &user).unwrap();
    assert!(outcome.imported);
    assert!(outcome.runtime_reload_required);

    let conn = open_state_connection(&state).unwrap();
    assert!(runtime_modified(&conn, true).unwrap());
    let config_version: i64 = conn
        .query_row("SELECT version FROM configs WHERE id = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    let group_version: i64 = conn
        .query_row("SELECT version FROM groups WHERE id = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert!(config_version > 0);
    assert!(group_version > 0);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn materializer_tolerates_legacy_orphan_group_node_rows() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    let runtime_dir = dir.join("config");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
            r#"
            DROP TABLE group_nodes;
            CREATE TABLE group_nodes (
                group_id INTEGER NOT NULL,
                node_id INTEGER NOT NULL,
                PRIMARY KEY(group_id, node_id),
                FOREIGN KEY(group_id) REFERENCES groups(id),
                FOREIGN KEY(node_id) REFERENCES nodes(id)
            );
            INSERT INTO configs(id, name, global, selected, version)
                VALUES(1, 'global', 'global {}', 1, 1);
            INSERT INTO dns(id, name, dns, selected, version)
                VALUES(1, 'dns', 'dns {}', 1, 1);
            INSERT INTO routings(id, name, routing, selected, version)
                VALUES(1, 'routing', 'routing { fallback: egress }', 1, 1);
            INSERT INTO groups(id, name, policy, version)
                VALUES(1, 'egress', 'random', 1);
            INSERT INTO systems(running, running_config_version, running_dns_version, running_routing_version, running_group_version_sum, running_group_ids)
                VALUES(1, 0, 0, 0, 0, '');
            "#,
        )
        .unwrap();
    insert_config_node(
        &conn,
        1,
        "resource_node",
        "http://127.0.0.1:9/node-under-test#resource-node",
        None,
    );
    conn.execute(
        "INSERT INTO group_nodes(group_id, node_id) VALUES(1, 1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO group_nodes(group_id, node_id) VALUES(1, 9999)",
        [],
    )
    .unwrap();

    let report = materialize_runtime(&state, Some(&runtime_dir), false).unwrap();
    assert_eq!(report["selected"]["configId"].as_i64(), Some(1));
    assert_eq!(report["contentIncluded"], json!(false));
    assert!(report.get("content").is_none());
    assert!(report["bytes"].as_u64().unwrap() > 0);
    assert!(runtime_dir.join("runtime/generated.dae").is_file());
    fs::remove_dir_all(dir).unwrap();
}
