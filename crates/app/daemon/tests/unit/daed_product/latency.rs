use super::*;
use ::config::Item;

pub(crate) fn test_config_with_node(node_name: &str, link: &str, group_name: &str) -> String {
    format!(
        r#"
global {{}}
node {{
    {node_name}: '{link}'
}}
group {{
    {group_name} {{
        filter: name({node_name})
        policy: random
    }}
}}
routing {{
    fallback: direct
}}
dns {{}}
"#
    )
}

pub(crate) fn node_link_from_config(content: &str, node_name: &str) -> String {
    let sections = parse_config(content).unwrap();
    sections
        .iter()
        .find(|section| section.name == "node")
        .and_then(|section| {
            section.items.iter().find_map(|item| {
                let Item::Param(param) = item else {
                    return None;
                };
                (param.key == node_name).then(|| param.val.clone())
            })
        })
        .unwrap_or_else(|| panic!("node {node_name} not found in test config"))
}

pub(crate) fn config_node_value(id: i64, node_name: &str, link: &str) -> Value {
    let content = test_config_with_node(node_name, link, "egress");
    build_runtime_config_from_content(&content).unwrap();
    let link = node_link_from_config(&content, node_name);
    let parsed = parse_node_link(&link, Some(node_name));
    json!({
        "id": id,
        "link": link,
        "name": parsed.display_name,
        "address": parsed.address,
        "protocol": parsed.protocol,
        "tag": node_name
    })
}

pub(crate) fn insert_config_node(
    conn: &Connection,
    id: i64,
    node_name: &str,
    link: &str,
    subscription_id: Option<i64>,
) {
    let content = test_config_with_node(node_name, link, "egress");
    build_runtime_config_from_content(&content).unwrap();
    let link = node_link_from_config(&content, node_name);
    let parsed = parse_node_link(&link, Some(node_name));
    conn.execute(
        "INSERT INTO nodes(id, link, name, address, protocol, tag, subscription_id)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            id,
            link,
            parsed.display_name,
            parsed.address,
            parsed.protocol,
            node_name,
            subscription_id
        ],
    )
    .unwrap();
}

fn latency_probe_node(id: i64, link: impl Into<String>) -> LatencyProbeNode {
    LatencyProbeNode::new(id, link.into())
}

#[test]
pub(crate) fn latency_diagnostics_have_explicit_dimensions_and_redact_links() {
    let dir = std::env::temp_dir().join(format!("daed-product-latency-seed-{}", fastrand::u64(..)));
    fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    insert_config_node(&conn, 11, "one", "socks://127.0.0.1:1080#one", None);
    insert_config_node(&conn, 12, "two", "socks://127.0.0.1:1081#two", None);
    store_node_latency_result(
        &conn,
        &NodeLatencyWrite {job_id:None,target:"fixture".into(),families:vec![serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10})],
            node_id: 11,
            node_link: "socks://127.0.0.1:1080#one".to_owned(),
            probe_generation: None,
            desired_state_revision: None,
            latency_ms: Some(37),
            alive: true,
            tested_at: iso8601_utc(42),
            message: None,
        },
    )
    .unwrap();
    store_node_latency_result(
        &conn,
        &NodeLatencyWrite {job_id:None,target:"fixture".into(),families:vec![serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10})],
            node_id: 12,
            node_link: "socks://127.0.0.1:1081#two".to_owned(),
            probe_generation: None,
            desired_state_revision: None,
            latency_ms: Some(10000),
            alive: false,
            tested_at: iso8601_utc(43),
            message: Some("timeout".to_owned()),
        },
    )
    .unwrap();

    let snapshots = list_stored_node_latencies_value(&state).unwrap();
    assert_eq!(snapshots["items"][0]["familyResults"][0]["family"], "ipv4");
    assert_eq!(
        snapshots["items"][0]["familyResults"][0]["probeType"],
        "tcp"
    );
    assert!(!snapshots.to_string().contains("127.0.0.1"));
    store_node_latency_result(&conn,&NodeLatencyWrite{
        job_id:None,target:"fixture".into(),node_id:11,node_link:"socks://127.0.0.1:1080#one".into(),
        probe_generation:None,desired_state_revision:None,latency_ms:None,alive:false,tested_at:iso8601_utc(50),message:None,
        families:vec![
         json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":false,"error_kind":"timeout","message":"opaque failure"}),
         json!({"family":"ipv6","probeType":"tcp","networkDimension":"tcp6","alive":false,"healthState":"unavailable"})
        ],
    }).unwrap();
    let failed = list_stored_node_latencies_value(&state).unwrap();
    let rows = &failed["items"][0]["familyResults"];
    assert_eq!(rows[0]["lastSuccessMs"], 10);
    assert_eq!(rows[0]["lastSuccessAt"], iso8601_utc(42));
    assert_eq!(rows[0]["status"], "timeout");
    assert_eq!(rows[0]["error_kind"], "timeout");
    assert_eq!(rows[1]["error_kind"], "unsupported_family");
    assert_eq!(rows[1]["status"], "not_applicable");
    assert!(rows[1]["lastSuccessMs"].is_null());
    conn.execute("DELETE FROM node_latency_dimensions", [])
        .unwrap();
    let history = list_stored_node_latencies_value(&state).unwrap();
    assert_eq!(history["items"][0]["needsRetest"], true);
    assert_eq!(history["items"][0]["alive"], false);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn empty_latency_probe_ids_rejected() {
    let dir = std::env::temp_dir().join(format!("daed-product-latency-{}", fastrand::u64(..)));
    fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    insert_config_node(&conn, 11, "one", "socks://127.0.0.1:1080#one", None);
    insert_config_node(&conn, 12, "two", "socks://127.0.0.1:1081#two", None);

    assert!(latency_probe_nodes_for_ids(&conn, &[]).is_err());
    let nodes = latency_probe_nodes_for_ids(&conn, &[11, 12]).unwrap();
    assert_eq!(
        nodes.iter().map(|node| node.id).collect::<Vec<_>>(),
        vec![11, 12]
    );

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn latency_snapshot_setup_failure_is_one_job_failure_without_node_poisoning() {
    if !crate::tests::in_isolated_process() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("daed-product-latency-job-{}", fastrand::u64(..)));
    fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state.db");
    ensure_state_schema(&state).unwrap();
    let conn = open_state_connection(&state).unwrap();
    insert_config_node(&conn, 11, "one", "socks://127.0.0.1:1080#one", None);
    insert_config_node(&conn, 12, "two", "socks://127.0.0.1:1081#two", None);
    drop(conn);

    let runtime = Arc::new(ProductRuntimeManager::new());
    let jobs = Arc::new(LatencyJobManager::default());
    let reclaim_before = allocator_reclaim_snapshot_json()["deferred"]["requestedTotal"]
        .as_u64()
        .unwrap_or(0);
    let value = enqueue_node_latency_job(
        &state,
        &dir,
        product_test_control_runtime(),
        Arc::clone(&runtime),
        Arc::clone(&jobs),
        1,
        control_api::subscription::LatencyRequest::parse(
            br#"{"scope":"all","client_request_id":"setup"}"#,
        )
        .unwrap(),
    )
    .unwrap();

    assert_eq!(value["items"].as_array().map(Vec::len), Some(0));
    assert_eq!(value["admission"].as_str(), Some("started"));
    assert_eq!(value["job"]["total"].as_u64(), Some(2));
    assert_eq!(value["job"]["completed"].as_u64(), Some(0));
    assert_eq!(value["job"]["status"].as_str(), Some("queued"));
    assert_eq!(value["job"]["persistPending"].as_u64(), Some(0));

    let mut current = current_node_latency_job_value(&jobs);
    for _ in 0..50 {
        let status = current["job"]["status"].as_str().unwrap_or_default();
        if !matches!(status, "queued" | "running" | "finalizing") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        current = current_node_latency_job_value(&jobs);
    }

    assert_eq!(
        current["job"]["status"].as_str(),
        Some("failed"),
        "job message: {:?}",
        current["job"]["message"]
    );
    assert!(
        current["job"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("no selected configs resource"))
    );
    assert_eq!(current["job"]["total"].as_u64(), Some(2));
    assert_eq!(current["job"]["completed"].as_u64(), Some(0));
    assert_eq!(current["job"]["persistPending"].as_u64(), Some(0));
    let stored = list_stored_node_latencies_value(&state).unwrap();
    let stored = stored["items"].as_array().unwrap();
    assert_eq!(stored.len(), 2);
    assert!(stored.iter().all(|item| item["testedAt"] == ""));
    let reclaim_after = allocator_reclaim_snapshot_json()["deferred"]["requestedTotal"]
        .as_u64()
        .unwrap_or(0);
    assert!(reclaim_after > reclaim_before);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
pub(crate) fn latency_probe_helper_accepts_runtime_config_request() {
    let content = test_config_with_node("one", "socks://127.0.0.1:1080#one", "egress");
    let request = json!({
        "schemaVersion": 1,
        "scope": "manual-latency-probe",
        "reloadGeneration": 7,
        "requestedLinks": [],
        "config": {
            "source": "selected-state-snapshot",
            "content": content,
        },
        "concurrency": 8,
    });
    let response =
        latency_probe_helper_response_from_request(request.to_string().as_bytes()).unwrap();
    assert_eq!(response["schemaVersion"].as_u64(), Some(1));
    assert_eq!(response["scope"].as_str(), Some("manual-latency-probe"));
    assert_eq!(response["reloadGeneration"].as_u64(), Some(7));
    assert_eq!(response["snapshots"].as_array().map(Vec::len), Some(0));
}

#[test]
pub(crate) fn latency_probe_helper_stream_accepts_runtime_config_request() {
    let content = test_config_with_node("one", "socks://127.0.0.1:1080#one", "egress");
    let request = json!({
        "schemaVersion": 1,
        "scope": "manual-latency-probe",
        "reloadGeneration": 7,
        "requestedLinks": [],
        "config": {
            "source": "current-runtime-config",
            "content": content,
        },
        "concurrency": 8,
    });
    let mut output = Vec::new();
    latency_probe_helper_response_lines_from_request(
        request.to_string().as_bytes(),
        &mut output,
        &std::sync::atomic::AtomicBool::new(false),
    )
    .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&output).unwrap()["type"],
        "end"
    );
}

#[test]
pub(crate) fn latency_probe_link_chunks_preserve_unique_order_and_node_mapping() {
    let nodes = vec![
        latency_probe_node(11, "socks://127.0.0.1:1080#one"),
        latency_probe_node(12, "socks://127.0.0.1:1081#two"),
        latency_probe_node(13, "socks://127.0.0.1:1080#one"),
        latency_probe_node(14, "socks://127.0.0.1:1082#three"),
    ];

    let chunks = latency_probe_link_chunks(&nodes, 2);
    assert_eq!(
        chunks,
        vec![
            vec![
                "socks://127.0.0.1:1080#one".to_owned(),
                "socks://127.0.0.1:1081#two".to_owned(),
            ],
            vec!["socks://127.0.0.1:1082#three".to_owned()],
        ]
    );

    let first_chunk_nodes = latency_probe_nodes_for_links(&nodes, &chunks[0]);
    assert_eq!(
        first_chunk_nodes
            .iter()
            .map(|node| node.id)
            .collect::<Vec<_>>(),
        vec![11, 12, 13]
    );
}

#[test]
pub(crate) fn latency_probe_single_dispatch_deduplicates_large_inputs() {
    let mut nodes = (0..1000)
        .map(|i| latency_probe_node(i, format!("socks://127.0.0.1:{}#node-{i}", i + 10000)))
        .collect::<Vec<_>>();
    nodes.push(latency_probe_node(1001, "socks://127.0.0.1:10000#node-0"));
    let links = latency_probe_unique_links(&nodes);
    assert_eq!(links.len(), 1000);
    assert_eq!(latency_probe_unique_link_count(&nodes), links.len());
    assert_eq!(latency_probe_nodes_for_links(&nodes, &links).len(), 1001);
}

#[test]
pub(crate) fn latency_probe_helper_timeout_scales_with_parallel_batches() {
    let tcp_timeout = std::time::Duration::from_secs(4);
    let small = latency_probe_helper_timeout(8, 8, tcp_timeout);
    let large = latency_probe_helper_timeout(8, 80, tcp_timeout);
    assert!(small >= std::time::Duration::from_secs(20));
    assert!(large > small);
}

#[test]
pub(crate) fn runtime_latency_snapshots_map_to_node_ids_by_link() {
    let nodes = vec![
        latency_probe_node(11, "socks://127.0.0.1:1080#one"),
        latency_probe_node(12, "socks://127.0.0.1:1081#two"),
    ];
    let snapshots = vec![
        json!({
            "name": "one",
            "linkHash": runtime_link_hash("socks://127.0.0.1:1080#one"),
            "linkIdentity": {
                "schemaVersion": 1,
                "displayName": "one",
                "linkHash": runtime_link_hash("socks://127.0.0.1:1080#one"),
                "redactedSource": "socks:<redacted>#one",
            },
            "latencyMs": 37,
            "alive": true,
            "reloadGeneration": 7,
            "checkedAtUnix": 42,"executionIdentity":control_api::subscription::runtime_execution_identity(&nodes[0].link),"targetIdentity":"fixture",
            "familyResults":[{"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","latencyMs":37,"alive":true}],
            "message": "37ms",
        }),
        json!({
            "name": "two",
            "linkHash": runtime_link_hash("socks://127.0.0.1:1081#two"),
            "linkIdentity": {
                "schemaVersion": 1,
                "displayName": "two",
                "linkHash": runtime_link_hash("socks://127.0.0.1:1081#two"),
                "redactedSource": "socks:<redacted>#two",
            },
            "latencyMs": null,
            "alive": false,
            "checkedAtUnix": 0,
            "message": "no latency result",
        }),
    ];
    assert!(
        snapshots
            .iter()
            .all(|snapshot| snapshot.get("link").is_none())
    );
    let (results, tested_ids) = runtime_node_latency_results_for_nodes(&nodes, &snapshots);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].node_id, 11);
    assert_eq!(results[0].probe_generation, Some(7));
    assert_eq!(results[0].latency_ms, Some(37));
    assert!(results[0].alive);
    assert_eq!(results[0].message, None);
    assert_eq!(results[0].tested_at, iso8601_utc(42));
    assert!(tested_ids.contains(&11));
    assert!(!tested_ids.contains(&12));
}

#[test]
pub(crate) fn streaming_latency_snapshot_writes_only_matching_nodes() {
    let nodes = vec![
        latency_probe_node(11, "socks://127.0.0.1:1080#one"),
        latency_probe_node(12, "socks://127.0.0.1:1081#two"),
    ];
    let snapshot = fake_runtime_tcp_latency_snapshot(&nodes[0].link);
    let streaming_results = node_latency_results_for_runtime_snapshots_only(&nodes, &[snapshot]);

    assert_eq!(streaming_results.len(), 1);
    assert_eq!(streaming_results[0].node_id, 11);
}

#[test]
pub(crate) fn one_runtime_node_index_maps_multiple_stream_callbacks() {
    let nodes = vec![
        latency_probe_node(11, "socks://127.0.0.1:1080#one"),
        latency_probe_node(12, "socks://127.0.0.1:1081#two"),
    ];
    let index = RuntimeNodeLatencyIndex::new(&nodes);

    let first = index
        .results_for_snapshots(&[fake_runtime_tcp_latency_snapshot(&nodes[0].link)])
        .0;
    let second = index
        .results_for_snapshots(&[fake_runtime_tcp_latency_snapshot(&nodes[1].link)])
        .0;

    assert_eq!(first.len(), 1);
    assert_eq!(first[0].node_id, 11);
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].node_id, 12);
}

#[test]
pub(crate) fn runtime_latency_failure_snapshot_is_tested_with_message() {
    let nodes = vec![latency_probe_node(21, "socks://127.0.0.1:1080#one")];
    let snapshots = vec![json!({
        "name": "one",
        "linkHash": runtime_link_hash("socks://127.0.0.1:1080#one"),
        "linkIdentity": {
            "schemaVersion": 1,
            "displayName": "one",
            "linkHash": runtime_link_hash("socks://127.0.0.1:1080#one"),
            "redactedSource": "socks:<redacted>#one",
        },
        "latencyMs": null,
        "alive": false,
        "checkedAtUnix": 84,"executionIdentity":control_api::subscription::runtime_execution_identity(&nodes[0].link),"targetIdentity":"fixture",
        "familyResults":[{"family":"ipv6","probeType":"tcp","networkDimension":"tcp6","latencyMs":null,"alive":false}],
        "message": "connect failed",
    })];
    assert!(snapshots[0].get("link").is_none());
    let (results, tested_ids) = runtime_node_latency_results_for_nodes(&nodes, &snapshots);
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].node_id, 21);
    assert_eq!(results[0].latency_ms, None);
    assert!(!results[0].alive);
    assert_eq!(results[0].message.as_deref(), Some("connect failed"));
    assert_eq!(results[0].tested_at, iso8601_utc(84));
    assert!(tested_ids.contains(&21));
}

#[test]
pub(crate) fn runtime_latency_failed_snapshot_with_placeholder_and_no_family_is_invalid() {
    let nodes = vec![latency_probe_node(22, "socks://127.0.0.1:1080#one")];
    let snapshots = vec![json!({
        "name": "one",
        "linkHash": runtime_link_hash("socks://127.0.0.1:1080#one"),
        "linkIdentity": {
            "schemaVersion": 1,
            "displayName": "one",
            "linkHash": runtime_link_hash("socks://127.0.0.1:1080#one"),
            "redactedSource": "socks:<redacted>#one",
        },
        "latencyMs": 10000,
        "alive": false,
        "checkedAtUnix": 85,
        "message": "TLS handshake failed unexpected EOF",
    })];
    let (results, tested_ids) = runtime_node_latency_results_for_nodes(&nodes, &snapshots);
    assert!(results.is_empty());
    assert!(tested_ids.is_empty());
}

#[test]
pub(crate) fn fake_runtime_latency_snapshot_redacts_raw_link() {
    let raw_link = "http://user:secret@127.0.0.1:1/node?token=secret#demo";
    let snapshot = fake_runtime_tcp_latency_snapshot(raw_link);
    assert!(snapshot.get("link").is_none(), "{snapshot}");
    assert_eq!(snapshot["name"], "demo");
    assert_eq!(snapshot["displayName"], "demo");
    assert_eq!(snapshot["linkHash"], runtime_link_hash(raw_link));
    assert_eq!(
        snapshot["linkIdentity"]["redactedSource"],
        "http:<redacted>#demo"
    );
    assert!(!snapshot.to_string().contains("user:secret"));
    assert!(!snapshot.to_string().contains("token=secret"));
}
