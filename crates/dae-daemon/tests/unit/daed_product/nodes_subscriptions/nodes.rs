use super::*;

#[test]
pub(crate) fn subscription_vmess_metadata_uses_protocol_parser() {
    let payload = STANDARD.encode(
        r#"{"v":"2","ps":"vmess-name","add":"vmess.example.com","port":"443","id":"11111111-1111-1111-1111-111111111111","aid":"0","net":"tcp","type":"none","host":"","path":"","tls":"tls"}"#,
    );
    let link = format!("vmess://{payload}");
    let parsed = parse_node_link(&link, None);
    assert_eq!(parsed.protocol, "vmess");
    assert_eq!(parsed.display_name, "vmess-name");
    assert_eq!(parsed.address, "vmess.example.com:443");
}

#[test]
pub(crate) fn node_labels_decode_uri_fragments_without_special_casing_nodes() {
    let content = test_config_with_node(
        "resource_node",
        "http://127.0.0.1:9/resource#%5Blabel%5Dresource-node",
        "egress",
    );
    let link = node_link_from_config(&content, "resource_node");
    let parsed = parse_node_link(&link, None);
    assert_eq!(parsed.display_name, "[label]resource-node");
    assert_eq!(
        decode_node_label("%5Blabel%5Dresource-node"),
        "[label]resource-node"
    );
    assert_eq!(decode_node_label("literal+plus"), "literal+plus");

    let node = json!({
        "id": 1,
        "name": parsed.display_name,
        "link": link
    });
    assert_eq!(runtime_node_tag(&node), RuntimeNodeTag::from_node_id(1));
}

#[test]
pub(crate) fn update_node_clears_latency_when_link_identity_changes() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    let node_id = 41_i64;
    let node_name = "editable-node";
    let initial_link = "http://127.0.0.1:9/initial#editable-node";
    let next_link = "http://127.0.0.2:9/next#editable-node";
    insert_config_node(&conn, node_id, node_name, initial_link, None);
    conn.execute(
        "INSERT INTO node_latency_results(node_id, latency_ms, alive, tested_at, message, updated_at)
             VALUES(?1, 23, 1, ?2, NULL, ?2)",
        params![node_id, "2026-06-26T00:00:00Z"],
    )
    .unwrap();
    drop(conn);

    let request = HttpRequest {
        method: "PUT".to_owned(),
        path: format!("/api/nodes/{node_id}"),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&json!({ "link": next_link })).unwrap(),
    };
    let response = update_node(&state, &request, node_id);
    assert_eq!(response.status, 200);

    let conn = open_state_connection(&state).unwrap();
    let stored_link: String = conn
        .query_row(
            "SELECT link FROM nodes WHERE id = ?1",
            params![node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored_link, next_link);
    let latency_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM node_latency_results WHERE node_id = ?1",
            params![node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(latency_rows, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn update_node_preserves_latency_for_label_only_changes() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    let node_id = 42_i64;
    let node_name = "label-node";
    let link = "http://127.0.0.3:9/resource#label-node";
    let renamed_link = "http://127.0.0.3:9/resource#renamed-link-label";
    let next_tag = "renamed-label-node";
    insert_config_node(&conn, node_id, node_name, link, None);
    conn.execute(
        "INSERT INTO node_latency_results(node_id, latency_ms, alive, tested_at, message, updated_at)
             VALUES(?1, 31, 1, ?2, NULL, ?2)",
        params![node_id, "2026-06-26T00:00:00Z"],
    )
    .unwrap();
    drop(conn);

    let tag_only_request = HttpRequest {
        method: "PUT".to_owned(),
        path: format!("/api/nodes/{node_id}"),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&json!({ "tag": next_tag })).unwrap(),
    };
    let response = update_node(&state, &tag_only_request, node_id);
    assert_eq!(response.status, 200);
    let conn = open_state_connection(&state).unwrap();
    let latency_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM node_latency_results WHERE node_id = ?1",
            params![node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(latency_rows, 1);
    let stored_tag: String = conn
        .query_row(
            "SELECT tag FROM nodes WHERE id = ?1",
            params![node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored_tag, next_tag);
    drop(conn);

    let link_and_tag_request = HttpRequest {
        method: "PUT".to_owned(),
        path: format!("/api/nodes/{node_id}"),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&json!({ "link": renamed_link, "tag": next_tag })).unwrap(),
    };
    let response = update_node(&state, &link_and_tag_request, node_id);
    assert_eq!(response.status, 200);
    let conn = open_state_connection(&state).unwrap();
    let latency_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM node_latency_results WHERE node_id = ?1",
            params![node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(latency_rows, 1);
    let stored_link: String = conn
        .query_row(
            "SELECT link FROM nodes WHERE id = ?1",
            params![node_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(stored_link, renamed_link);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn inactive_manual_node_changes_advance_external_input_once_per_transaction() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    snapshot_selected_runtime_resources(&state);

    let import = HttpRequest {
        method: "POST".to_owned(),
        path: "/api/nodes".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&json!({
            "args": [
                {"link": "http://127.0.0.1:9/one#one"},
                {"link": "http://127.0.0.2:9/two#two"}
            ]
        }))
        .unwrap(),
    };
    let response = import_nodes(&state, &import, None);
    assert_eq!(response.status, 200);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    let first_id = body["items"][0]["node"]["id"].as_i64().unwrap();
    let second_id = body["items"][1]["node"]["id"].as_i64().unwrap();
    let conn = open_state_connection(&state).unwrap();
    assert!(!runtime_modified(&conn, true).unwrap());
    assert_eq!(current_runtime_external_input_version(&conn).unwrap(), 1);
    drop(conn);

    materialize_runtime(&state, None, false).unwrap();
    let update = HttpRequest {
        method: "PUT".to_owned(),
        path: format!("/api/nodes/{first_id}"),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&json!({
            "link": "http://127.0.0.3:9/changed#one"
        }))
        .unwrap(),
    };
    assert_eq!(update_node(&state, &update, first_id).status, 200);
    let conn = open_state_connection(&state).unwrap();
    assert!(!runtime_modified(&conn, true).unwrap());
    assert_eq!(current_runtime_external_input_version(&conn).unwrap(), 2);
    drop(conn);

    materialize_runtime(&state, None, false).unwrap();
    let tag_only = HttpRequest {
        method: "PUT".to_owned(),
        path: format!("/api/nodes/{first_id}"),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&json!({"tag": "display-only"})).unwrap(),
    };
    assert_eq!(update_node(&state, &tag_only, first_id).status, 200);
    let conn = open_state_connection(&state).unwrap();
    assert!(!runtime_modified(&conn, true).unwrap());
    assert_eq!(current_runtime_external_input_version(&conn).unwrap(), 2);
    drop(conn);

    let delete = HttpRequest {
        method: "DELETE".to_owned(),
        path: "/api/nodes".to_owned(),
        query: HashMap::new(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&json!({"ids": [first_id, second_id, second_id]})).unwrap(),
    };
    let response = delete_nodes(&state, &delete);
    assert_eq!(response.status, 200);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(body["removed"], json!(2));
    let conn = open_state_connection(&state).unwrap();
    assert!(!runtime_modified(&conn, true).unwrap());
    assert_eq!(current_runtime_external_input_version(&conn).unwrap(), 3);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn mixed_node_import_preserves_order_tags_and_one_version_per_batch() {
    let dir = std::env::temp_dir().join(format!("daed-product-test-{}", fastrand::u64(..)));
    let state = dir.join("daed.db");
    ensure_state_schema(&state).unwrap();
    let import = |body: Value| {
        let req = HttpRequest {
            method: "POST".to_owned(),
            path: "/api/nodes".to_owned(),
            query: HashMap::new(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&body).unwrap(),
        };
        let response = import_nodes(&state, &req, None);
        assert_eq!(response.status, 200);
        serde_json::from_slice::<Value>(&response.body).unwrap()
    };
    let first = "http://127.0.0.1:9/a#one";
    let last = "http://127.0.0.2:9/b#two";
    let result = import(json!({"args": [
        {"link":first,"tag":"example"}, {}, {"link":"mierus://"}, {"link":last}
    ]}));
    let items = result["items"].as_array().unwrap();
    assert_eq!(items.len(), 4);
    assert_eq!(items[0]["link"], first);
    assert_eq!(items[0]["node"]["tag"], "example");
    assert_eq!(
        items[1],
        json!({"link":"","node":null,"error":"link is required"})
    );
    assert!(items[2]["error"].is_string() && items[2]["node"].is_null());
    assert_eq!(items[3]["node"]["link"], last);
    assert!(items[3]["error"].is_null() && items[3]["node"]["tag"].is_null());
    assert_eq!(import(json!({"args":[]})), json!({"items":[]}));
    assert!(import(json!({}))["items"][0]["error"].is_string());
    let version =
        || current_runtime_external_input_version(&open_state_connection(&state).unwrap()).unwrap();
    assert_eq!(version(), 1);
    let single = import(json!({"link":"http://127.0.0.3:9/c#three"}));
    assert_eq!(single["items"][0]["node"]["name"], "three");
    assert_eq!(version(), 2);
    fs::remove_dir_all(dir).unwrap();
}
