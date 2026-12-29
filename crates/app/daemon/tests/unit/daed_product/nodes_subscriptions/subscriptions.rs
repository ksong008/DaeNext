use super::*;

#[test]
pub(crate) fn subscription_schema_migrates_proxy_and_live_group_binding_fields() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    if let Some(parent) = state.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let conn = Connection::open(&state).unwrap();
    conn.execute_batch(
        r#"
        CREATE TABLE subscriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            updated_at TEXT NOT NULL DEFAULT '',
            link TEXT NOT NULL,
            cron_exp TEXT DEFAULT '10 */6 * * *',
            cron_enable INTEGER DEFAULT 1,
            status TEXT NOT NULL DEFAULT '',
            info TEXT NOT NULL DEFAULT '',
            tag TEXT UNIQUE
        );
        INSERT INTO subscriptions(id, updated_at, link, status, info, tag)
        VALUES(7, 'now', 'https://subscription.invalid/list', 'imported', '', 'legacy');
        CREATE TABLE nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            link TEXT NOT NULL,
            name TEXT NOT NULL,
            address TEXT NOT NULL,
            protocol TEXT NOT NULL,
            tag TEXT UNIQUE,
            subscription_id INTEGER NULL
        );
        CREATE TABLE groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            policy TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 0,
            system_id INTEGER NULL
        );
        CREATE TABLE group_nodes (
            group_id INTEGER NOT NULL,
            node_id INTEGER NOT NULL,
            PRIMARY KEY(group_id, node_id)
        );
        INSERT INTO nodes(id, link, name, address, protocol, subscription_id)
        VALUES(11, 'socks://127.0.0.1:1080#legacy', 'legacy', '127.0.0.1', 'socks', 7);
        INSERT INTO groups(id, name, policy, version)
        VALUES(9, 'legacy-group', 'min', 0);
        INSERT INTO group_nodes(group_id, node_id) VALUES(9, 11);
        "#,
    )
    .unwrap();
    drop(conn);

    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    let has_use_proxy = {
        let mut stmt = conn.prepare("PRAGMA table_info(subscriptions)").unwrap();
        let rows = stmt.query_map([], |row| row.get::<_, String>(1)).unwrap();
        rows.map(|row| row.unwrap())
            .any(|column| column == "use_proxy")
    };
    assert!(has_use_proxy);
    let legacy = get_subscription_value(&state, 7).unwrap().unwrap();
    assert_eq!(legacy.get("excludeKeywords"), Some(&Value::Null));
    assert!(legacy["fetchDns"].is_null() && legacy["nodeDns"].is_null());
    let use_proxy: i64 = conn
        .query_row(
            "SELECT use_proxy FROM subscriptions WHERE id = 7",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(use_proxy, 0);
    let binding: (String, Option<i64>) = conn
        .query_row(
            "SELECT binding_mode, source_subscription_id FROM group_nodes
             WHERE group_id = 9 AND node_id = 11",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(binding, ("subscription".to_owned(), Some(7)));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn create_subscription_persists_use_proxy_flag() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let subscription_dir = dir.join("sub");
    fs::create_dir_all(&subscription_dir).unwrap();
    let file_path = subscription_dir.join("test.sub");
    fs::write(&file_path, b"vless://uuid@example.com:443#proxied\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/subscriptions".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"link":"file://sub/test.sub","tag":"proxied","useProxy":true}"#.to_vec(),
    };

    let runtime = ProductRuntimeManager::new();
    let control_runtime = product_test_control_runtime();
    let response = create_subscription(&control_runtime, &state, &dir, &runtime, &request);
    assert_eq!(response.status, 201);
    let subscriptions = list_subscriptions_value(&state, false).unwrap();
    assert_eq!(subscriptions["items"][0]["useProxy"], json!(true));
    let conn = open_state_connection(&state).unwrap();
    let use_proxy: i64 = conn
        .query_row(
            "SELECT use_proxy FROM subscriptions WHERE tag = 'proxied'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(use_proxy, 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn failed_initial_fetch_retains_a_retryable_subscription_without_node_errors() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let unavailable = TcpListener::bind("127.0.0.1:0").unwrap();
    let unavailable_address = unavailable.local_addr().unwrap();
    drop(unavailable);
    let source_link =
        format!("http://{unavailable_address}/subscription?token=must-not-enter-error");
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/subscriptions".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&json!({
            "link": source_link,
            "tag": "retry-after-fetch-error",
            "cronEnable": false,
        }))
        .unwrap(),
    };
    let runtime = ProductRuntimeManager::new();
    let control_runtime = product_test_control_runtime();

    let response = create_subscription(&control_runtime, &state, &dir, &runtime, &request);
    assert_eq!(response.status, 201);
    let response: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(response["subscriptionCreated"], true);
    assert_eq!(response["fetched"], false);
    assert_eq!(response["refreshOutcome"], "fetch-failed-preserved");
    assert_eq!(response["fetchError"]["code"], "connect");
    assert_eq!(response["fetchError"]["retryable"], true);
    assert_eq!(response["importedNodeCount"], 0);
    assert_eq!(response["failedNodeCount"], 0);
    assert_eq!(response["partialFailure"], true);
    assert!(response["nodeImportResult"].as_array().unwrap().is_empty());
    let error = response["error"].as_str().unwrap();
    assert!(error.contains("initial fetch failed"));
    assert!(!error.contains("must-not-enter-error"));
    assert!(!error.contains("node import"));

    let subscription_id = response["subscription"]["id"].as_i64().unwrap();
    let conn = open_state_connection(&state).unwrap();
    let (status, info): (String, String) = conn
        .query_row(
            "SELECT status, info FROM subscriptions WHERE id = ?1",
            params![subscription_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(status, "fetch_error");
    assert_eq!(info, "subscription endpoint connection failed");
    assert!(!info.contains("must-not-enter-error"));
    assert_eq!(
        count_nodes_for_subscription(&conn, subscription_id).unwrap(),
        0
    );
    drop(conn);

    let replacement = dir.join("retry.sub");
    fs::write(&replacement, b"socks://127.0.0.1:1080#retried\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let update = HttpRequest {
        method: "PATCH".to_owned(),
        path: format!("/api/subscriptions/{subscription_id}"),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"link":"file://retry.sub"}"#.to_vec(),
    };
    assert_eq!(
        update_subscription(&state, &update, subscription_id).status,
        200
    );
    let refreshed = refresh_subscription(&control_runtime, &state, &dir, &runtime, subscription_id);
    assert_eq!(refreshed.status, 200);
    let refreshed: Value = serde_json::from_slice(&refreshed.body).unwrap();
    assert_eq!(refreshed["fetched"], true);
    assert!(refreshed["fetchError"].is_null());
    assert_eq!(refreshed["admittedNodeCount"], 1);
    assert_eq!(
        count_nodes_for_subscription(&open_state_connection(&state).unwrap(), subscription_id)
            .unwrap(),
        1
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn subscription_create_delete_operations_are_serialized() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let subscription_dir = dir.join("sub");
    fs::create_dir_all(&subscription_dir).unwrap();
    let file_path = subscription_dir.join("test.sub");
    fs::write(&file_path, b"vless://uuid@example.com:443#serialized\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let control_runtime = product_test_control_runtime();
    let mut handles = Vec::new();
    for index in 0..6 {
        let state = state.clone();
        let dir = dir.clone();
        let control_runtime = Arc::clone(&control_runtime);
        handles.push(thread::spawn(move || {
            let body = serde_json::to_vec(&json!({
                "link": "file://sub/test.sub",
                "tag": format!("serialized-{index}"),
                "cronEnable": false
            }))
            .unwrap();
            let request = HttpRequest {
                method: "POST".to_owned(),
                path: "/api/subscriptions".to_owned(),
                query: HashMap::new(),
                headers: HashMap::new(),
                body,
            };
            let runtime = ProductRuntimeManager::new();
            let response = create_subscription(&control_runtime, &state, &dir, &runtime, &request);
            assert_eq!(response.status, 201);
            let value: Value = serde_json::from_slice(&response.body).unwrap();
            let id = value["subscription"]["id"].as_i64().unwrap();
            assert_eq!(delete_subscription(&state, id).unwrap(), 1);
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }

    let conn = open_state_connection(&state).unwrap();
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM subscriptions", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn concurrent_subscription_creates_report_one_typed_tag_conflict() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let subscription_dir = dir.join("sub");
    fs::create_dir_all(&subscription_dir).unwrap();
    let file_path = subscription_dir.join("test.sub");
    fs::write(&file_path, b"socks://127.0.0.1:1080#conflict\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let barrier = Arc::new(std::sync::Barrier::new(2));
    let control_runtime = product_test_control_runtime();
    let mut handles = Vec::new();
    for _ in 0..2 {
        let state = state.clone();
        let dir = dir.clone();
        let barrier = Arc::clone(&barrier);
        let control_runtime = Arc::clone(&control_runtime);
        handles.push(thread::spawn(move || {
            let request = HttpRequest {
                method: "POST".to_owned(),
                path: "/api/subscriptions".to_owned(),
                query: HashMap::new(),
                headers: HashMap::new(),
                body: br#"{"link":"file://sub/test.sub","tag":"same-tag","cronEnable":false}"#
                    .to_vec(),
            };
            let runtime = ProductRuntimeManager::new();
            barrier.wait();
            create_subscription(&control_runtime, &state, &dir, &runtime, &request)
        }));
    }

    let mut responses = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect::<Vec<_>>();
    responses.sort_by_key(|response| response.status);
    assert_eq!(
        responses
            .iter()
            .map(|response| response.status)
            .collect::<Vec<_>>(),
        vec![201, 409]
    );
    let conflict: Value = serde_json::from_slice(&responses[1].body).unwrap();
    assert_eq!(conflict["errorCode"], "subscription_tag_conflict");
    assert_eq!(conflict["retryable"], false);
    assert!(!conflict["error"].as_str().unwrap().contains("UNIQUE"));
    assert!(
        !conflict["error"]
            .as_str()
            .unwrap()
            .contains("subscriptions")
    );

    let conn = open_state_connection(&state).unwrap();
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM subscriptions", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM nodes", [], |row| row.get::<_, i64>(0))
            .unwrap(),
        1
    );
    drop(conn);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn subscriptions_without_tags_remain_independent() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let subscription_dir = dir.join("sub");
    fs::create_dir_all(&subscription_dir).unwrap();
    let file_path = subscription_dir.join("test.sub");
    fs::write(&file_path, b"socks://127.0.0.1:1080#untagged\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let request = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/subscriptions".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: br#"{"link":"file://sub/test.sub","cronEnable":false}"#.to_vec(),
    };
    let runtime = ProductRuntimeManager::new();
    let control_runtime = product_test_control_runtime();

    assert_eq!(
        create_subscription(&control_runtime, &state, &dir, &runtime, &request).status,
        201
    );
    assert_eq!(
        create_subscription(&control_runtime, &state, &dir, &runtime, &request).status,
        201
    );
    assert_eq!(
        open_state_connection(&state)
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM subscriptions WHERE tag IS NULL",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap(),
        2
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn delete_subscription_removes_dependent_node_state() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    let subscription_id = 7_i64;
    let group_id = 9_i64;
    let subscription_tag = "subscription-under-test";
    let group_name = "resource_group";
    let removed_node_id = 51_i64;
    let retained_node_id = 52_i64;
    let removed_node_name = "subscription-node";
    let retained_node_name = "manual-node";
    conn.execute(
        "INSERT INTO subscriptions(id, updated_at, link, status, info, tag)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            subscription_id,
            "2026-06-26T00:00:00Z",
            "https://subscription.invalid/list",
            "fetched",
            "",
            subscription_tag
        ],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO groups(id, name, policy, version) VALUES(?1, ?2, ?3, 1)",
        params![group_id, group_name, "random"],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO group_subscriptions(group_id, subscription_id) VALUES(?1, ?2)",
        params![group_id, subscription_id],
    )
    .unwrap();
    insert_config_node(
        &conn,
        removed_node_id,
        removed_node_name,
        "http://127.0.0.4:9/subscription#subscription-node",
        Some(subscription_id),
    );
    insert_config_node(
        &conn,
        retained_node_id,
        retained_node_name,
        "http://127.0.0.5:9/manual#manual-node",
        None,
    );
    for node_id in [removed_node_id, retained_node_id] {
        conn.execute(
            "INSERT INTO group_nodes(group_id, node_id) VALUES(?1, ?2)",
            params![group_id, node_id],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO node_latency_results(node_id, latency_ms, alive, tested_at, message, updated_at)
                 VALUES(?1, 17, 1, ?2, NULL, ?2)",
            params![node_id, "2026-06-26T00:00:00Z"],
        )
        .unwrap();
    }
    drop(conn);

    let removed = delete_subscription(&state, subscription_id).unwrap();
    assert_eq!(removed, 1);
    let conn = open_state_connection(&state).unwrap();
    let external_input_version = current_runtime_external_input_version(&conn).unwrap();
    assert_eq!(external_input_version, 1);
    let group_version: i64 = conn
        .query_row(
            "SELECT version FROM groups WHERE id = ?1",
            params![group_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(group_version, 2);
    let subscription_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM subscriptions WHERE id = ?1",
            params![subscription_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(subscription_rows, 0);
    let removed_node_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM nodes WHERE id = ?1",
            params![removed_node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(removed_node_rows, 0);
    let removed_group_nodes: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM group_nodes WHERE node_id = ?1",
            params![removed_node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(removed_group_nodes, 0);
    let removed_latency_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM node_latency_results WHERE node_id = ?1",
            params![removed_node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(removed_latency_rows, 0);
    let group_subscription_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM group_subscriptions WHERE subscription_id = ?1",
            params![subscription_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(group_subscription_rows, 0);
    let retained_node_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM nodes WHERE id = ?1",
            params![retained_node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained_node_rows, 1);
    let retained_group_nodes: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM group_nodes WHERE node_id = ?1",
            params![retained_node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained_group_nodes, 1);
    let retained_latency_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM node_latency_results WHERE node_id = ?1",
            params![retained_node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(retained_latency_rows, 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn subscription_dns_update_is_partial_and_invalidates_only_affected_probe_keys() {
    use control_api::subscription::{
        current_latency_probe_nodes, latency_probe_nodes_for_ids, latency_probe_unique_links,
    };
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    snapshot_selected_runtime_resources(&state);
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch("
        INSERT INTO subscriptions(id,link,tag) VALUES (1,'file://sub/one','one'), (2,'file://sub/two','two');
        INSERT INTO nodes(id,link,name,address,protocol,subscription_id) VALUES
         (11,'socks5://same.invalid:1080','same','same.invalid','socks5',1),
         (12,'socks5://same.invalid:1080','same','same.invalid','socks5',2);
        INSERT INTO groups(id,name,policy,version) VALUES(31,'egress','random',1);
        INSERT INTO group_nodes(group_id,node_id) VALUES (31,11);
        INSERT INTO group_subscriptions(group_id,subscription_id) VALUES(31,2);
        UPDATE routings SET routing='routing { fallback: egress }' WHERE id=1;
    ").unwrap();
    let update = |id, value: Value| {
        update_subscription(
            &state,
            &HttpRequest {
                method: "PUT".to_owned(),
                path: format!("/api/subscriptions/{id}"),
                query: HashMap::new(),
                headers: HashMap::new(),
                body: serde_json::to_vec(&value).unwrap(),
            },
            id,
        )
    };
    let nodes = || latency_probe_nodes_for_ids(&conn, &[11, 12]).unwrap();
    let old = nodes();
    assert_eq!(latency_probe_unique_links(&old).len(), 1);
    assert_eq!(update(1, json!({"fetchDns":"[::1]:53"})).status, 200);
    assert_eq!(nodes(), old);
    assert_eq!(update(1, json!({"nodeDns":"bad:53"})).status, 400);
    assert_eq!(update(1, json!({"nodeDns":" 192.0.2.1:53 "})).status, 200);
    assert_eq!(update(2, json!({"nodeDns":"192.0.2.2:53"})).status, 200);
    assert_eq!(
        get_subscription_value(&state, 1).unwrap().unwrap()["fetchDns"],
        "[::1]:53"
    );
    let distinct = nodes();
    assert_eq!(latency_probe_unique_links(&distinct).len(), 2);
    assert!(current_latency_probe_nodes(&conn, &old).unwrap().is_empty());
    let materialized = materialize_runtime(&state, None, true).unwrap();
    let config =
        build_runtime_config_from_content(materialized["content"].as_str().unwrap()).unwrap();
    assert_eq!(config.link_dns.nodes.len(), 2);
    assert_eq!(update(1, json!({"fetchDns":null,"nodeDns":""})).status, 200);
    assert_eq!(
        current_latency_probe_nodes(&conn, &distinct).unwrap(),
        vec![distinct[1].clone()]
    );
    assert_eq!(nodes()[0], old[0]);
    let cleared = get_subscription_value(&state, 1).unwrap().unwrap();
    assert!(cleared["fetchDns"].is_null() && cleared["nodeDns"].is_null());
    drop(conn);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn subscription_dns_named_resolvers_stay_separate_across_materialization_and_probes() {
    use control_api::subscription::{
        current_latency_probe_nodes, latency_probe_nodes_for_ids, subscription_source_by_id,
    };
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    snapshot_selected_runtime_resources(&state);
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch("
        UPDATE dns SET dns='dns {}' WHERE selected=1;
        INSERT INTO dns(id,name,dns) VALUES(90,'no-bootstrap','dns {}');
        INSERT INTO subscriptions(id,link,tag) VALUES(1,'https://feed.invalid/list','one');
        INSERT INTO nodes(id,link,name,address,protocol,subscription_id) VALUES (11,'socks5://server.invalid:1080','one','server.invalid','socks5',1);
        INSERT INTO groups(id,name,policy,version) VALUES(31,'egress','random',1);
        INSERT INTO group_subscriptions(group_id,subscription_id) VALUES(31,1);
        UPDATE routings SET routing='routing { fallback: egress }' WHERE id=1;
    ").unwrap();
    let request = |value: Value| HttpRequest {
        method: "PUT".into(),
        path: String::new(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&value).unwrap(),
    };
    let update = |body| update_subscription(&state, &request(body), 1).status;
    let change = |raw: &str| {
        control_api::update_section(&state, &request(json!({"dns":raw})), SectionKind::Dns, 1)
            .status
    };
    let probes = || latency_probe_nodes_for_ids(&conn, &[11]).unwrap();
    let source = || subscription_source_by_id(&state, 1).unwrap().fetch_dns;
    let fetch = "https://download.invalid/list";
    let node = "quic://nodes.invalid:853";
    let plain = probes();
    assert_eq!(update(json!({"fetchDns":fetch})), 400);
    assert_eq!(update(json!({"nodeDns":node})), 400);
    assert!(source().is_none());
    assert_eq!(change("dns { bootstrap: '127.0.0.1:5353' }"), 200);
    assert_eq!(update(json!({"fetchDns":fetch})), 200);
    assert_eq!(probes(), plain);
    assert_eq!(source().unwrap().endpoint(), fetch);
    assert_eq!(update(json!({"nodeDns":node})), 200);
    let keys = probes();
    assert!(keys[0].link.contains(node));
    assert!(!keys[0].link.contains(fetch));
    let content = materialize_runtime(&state, None, true).unwrap();
    let raw = content["content"].as_str().unwrap();
    assert!(!raw.contains(fetch));
    let config = build_runtime_config_from_content(raw).unwrap();
    let runtime = config.link_dns.nodes.values().next().unwrap();
    assert_eq!(runtime.endpoint(), node);
    assert_eq!(runtime.bootstrap(), source().unwrap().bootstrap());
    assert!(keys[0].link.contains(&runtime.execution_key()));
    assert_eq!(update(json!({"fetchDns":null})), 200);
    assert!(source().is_none());
    assert_eq!(probes(), keys);
    assert_eq!(change("dns {}"), 400);
    assert!(control_api::select_section_transactionally(&state, SectionKind::Dns, 90).is_err());
    assert_eq!(probes(), keys);
    assert_eq!(change("dns { bootstrap: '127.0.0.1:5354' }"), 200);
    assert!(
        current_latency_probe_nodes(&conn, &keys)
            .unwrap()
            .is_empty()
    );
    assert_eq!(update(json!({"nodeDns":null})), 200);
    assert_eq!(probes(), plain);
    assert_eq!(change("dns {}"), 200);
    drop(conn);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn subscription_exclusions_apply_at_import_and_refresh() {
    let dir = std::env::temp_dir().join(format!("daed-exclude-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let path = dir.join("feed.sub");
    let feed = "socks://127.0.0.1:1091#HongKong\nsocks://127.0.0.1:1092#Tokyo\nsocks://127.0.0.1:1093#Taipei\n";
    fs::write(&path, feed).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let request = |body: Value| HttpRequest {
        method: "POST".to_owned(),
        path: "/api/subscriptions".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&body).unwrap(),
    };
    let runtime = ProductRuntimeManager::new();
    let control = product_test_control_runtime();
    let response = create_subscription(
        &control,
        &state,
        &dir,
        &runtime,
        &request(json!({
            "link":"file://feed.sub","excludeKeywords":" , KONG，tai, .* ,","cronEnable":false
        })),
    );
    assert_eq!(response.status, 201);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(body["excludedNodeCount"], 2);
    assert_eq!(body["importedNodeCount"], 1);
    assert_eq!(body["failedNodeCount"], 0);
    let id = body["subscription"]["id"].as_i64().unwrap();
    let count =
        || count_nodes_for_subscription(&open_state_connection(&state).unwrap(), id).unwrap();
    let update = |body| update_subscription(&state, &request(body), id).status;
    let refresh = || {
        let response = refresh_subscription(&control, &state, &dir, &runtime, id);
        assert_eq!(response.status, 200);
        serde_json::from_slice::<Value>(&response.body).unwrap()
    };
    assert_eq!(count(), 1);
    assert_eq!(update(json!({"tag":"keep"})), 200);
    assert_eq!(update(json!({"excludeKeywords":42})), 400);
    assert_eq!(update(json!({"excludeKeywords":"a".repeat(513)})), 400);
    assert_eq!(refresh()["excludedNodeCount"], 2);
    assert_eq!(update(json!({"excludeKeywords":"o,TAI"})), 200);
    fs::write(&path, "").unwrap();
    assert_eq!(refresh()["preservedExistingNodes"], true);
    assert_eq!(count(), 1);
    fs::write(&path, feed).unwrap();
    let all = refresh();
    assert_eq!(all["excludedNodeCount"], 3);
    assert_eq!(all["admittedNodeCount"], 0);
    assert_eq!(all["runtimeInputChanged"], true);
    assert_eq!(count(), 0);
    assert_eq!(update(json!({"excludeKeywords":"  "})), 200);
    assert_eq!(refresh()["admittedNodeCount"], 3);
    assert_eq!(count(), 3);
    fs::remove_dir_all(dir).unwrap();
}
