use super::*;

fn temp_state(name: &str) -> (PathBuf, PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("daed-product-latency-{name}-{}", fastrand::u64(..)));
    fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state.db");
    ensure_state_schema(&state).unwrap();
    (dir, state)
}

fn insert_latency_probe_node(conn: &Connection, id: i64, link: &str) {
    let parsed = parse_node_link(link, Some(&format!("node-{id}")));
    conn.execute(
        "INSERT INTO nodes(id, link, name, address, protocol, tag, subscription_id)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, NULL)",
        params![
            id,
            link,
            parsed.display_name,
            parsed.address,
            parsed.protocol,
            format!("node-{id}")
        ],
    )
    .unwrap();
}

#[test]
fn latency_admission_request_keys_are_scoped_and_survive_restart() {
    use control_api::subscription::{LatencyAdmission as Admission, LatencyRequest};
    let (dir, state) = temp_state("admit");
    let conn = open_state_connection(&state).unwrap();
    for i in 1..=2 {
        insert_latency_probe_node(&conn, i, &format!("socks://127.0.0.1:1#{i}"))
    }
    let jobs = LatencyJobManager::default();
    let req = |key: &str, ids: Vec<i64>| {
        LatencyRequest::parse(
            json!({"scope":"selected","ids":ids,"client_request_id":key})
                .to_string()
                .as_bytes(),
        )
        .unwrap()
    };
    assert!(jobs.admit(&state, 1, req("a", vec![99])).is_err());
    let Admission::Start(job, nodes) = jobs.admit(&state, 1, req("a", vec![2, 1, 2])).unwrap()
    else {
        panic!()
    };
    assert_eq!(nodes.len(), 2);
    let id = job.id();
    assert!(matches!(
        jobs.admit(&state, 1, req("a", vec![1])).unwrap(),
        Admission::Conflict("request_id_conflict", _)
    ));
    assert!(matches!(
        jobs.admit(&state, 2, req("a", vec![1, 2])).unwrap(),
        Admission::Conflict("job_busy", _)
    ));
    assert!(jobs.request_cancel(id + 1).is_err());
    assert!(!job.cancellation().is_requested());
    jobs.request_cancel(id).unwrap();
    jobs.request_cancel(id).unwrap();
    assert!(job.cancellation().is_requested());
    assert!(matches!(
        jobs.admit(&state, 1, req("b", vec![1])).unwrap(),
        Admission::Conflict("job_busy", _)
    ));
    jobs.finish(id, &state, None);
    conn.execute("DELETE FROM nodes WHERE id=2", []).unwrap();
    let jobs = LatencyJobManager::default();
    let Admission::Replay(v) = jobs.admit(&state, 1, req("a", vec![1, 2])).unwrap() else {
        panic!()
    };
    assert_eq!(v["id"], id);
    assert_eq!(v["status"], "cancelled");
    assert_eq!(v["unfinished"], 2);
    let Admission::Start(next, _) = jobs.admit(&state, 1, req("b", vec![1])).unwrap() else {
        panic!()
    };
    assert_ne!(next.id(), id);
    assert!(jobs.request_cancel(id).is_err());
    assert!(!next.cancellation().is_requested());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn concurrent_latency_admission_starts_exactly_one_job() {
    use control_api::subscription::{LatencyAdmission, LatencyRequest};
    let (dir, state) = temp_state("race");
    insert_latency_probe_node(
        &open_state_connection(&state).unwrap(),
        1,
        "socks://127.0.0.1:1#one",
    );
    let jobs = LatencyJobManager::default();
    thread::scope(|scope| {
        let jobs = &jobs;
        let state = &state;
        let workers = (0..8)
            .map(|n| {
                scope.spawn(move || {
                    let request = LatencyRequest::parse(
                        json!({"scope":"all","client_request_id":n.to_string()})
                            .to_string()
                            .as_bytes(),
                    )
                    .unwrap();
                    matches!(
                        jobs.admit(state, 1, request).unwrap(),
                        LatencyAdmission::Start(..)
                    )
                })
            })
            .collect::<Vec<_>>();
        assert_eq!(
            workers
                .into_iter()
                .map(|w| w.join().unwrap() as usize)
                .sum::<usize>(),
            1
        );
    });
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn current_latency_probe_nodes_skip_deleted_or_changed_nodes() {
    let (dir, state) = temp_state("current-nodes");
    let conn = open_state_connection(&state).unwrap();
    insert_latency_probe_node(&conn, 1, "socks://127.0.0.1:1080#one");
    insert_latency_probe_node(&conn, 2, "socks://127.0.0.1:1081#two");
    conn.execute(
        "UPDATE nodes SET link = ?1 WHERE id = ?2",
        params!["socks://127.0.0.1:2081#two", 2_i64],
    )
    .unwrap();
    conn.execute("DELETE FROM nodes WHERE id = ?1", params![1_i64])
        .unwrap();

    let nodes = vec![
        LatencyProbeNode::new(1, "socks://127.0.0.1:1080#one".to_owned()),
        LatencyProbeNode::new(2, "socks://127.0.0.1:1081#two".to_owned()),
    ];

    let current = current_latency_probe_nodes(&conn, &nodes).unwrap();

    assert!(current.is_empty());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn write_node_latency_results_skips_deleted_or_changed_nodes() {
    let (dir, state) = temp_state("write-current");
    let mut conn = open_state_connection(&state).unwrap();
    insert_latency_probe_node(&conn, 1, "socks://127.0.0.1:1080#one");
    insert_latency_probe_node(&conn, 3, "socks://127.0.0.1:1082#three");
    conn.execute(
        "UPDATE nodes SET link = ?1 WHERE id = ?2",
        params!["socks://127.0.0.1:2082#three", 3_i64],
    )
    .unwrap();
    let results = vec![
        NodeLatencyWrite {
            job_id: None,
            target: "fixture".into(),
            families: vec![
                serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10}),
            ],
            node_id: 1,
            node_link: "socks://127.0.0.1:1080#one".to_owned(),
            probe_generation: None,
            desired_state_revision: None,
            latency_ms: Some(11),
            alive: true,
            tested_at: "2026-06-29T00:00:00Z".to_owned(),
            message: None,
        },
        NodeLatencyWrite {
            job_id: None,
            target: "fixture".into(),
            families: vec![
                serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10}),
            ],
            node_id: 2,
            node_link: "socks://127.0.0.1:1081#two".to_owned(),
            probe_generation: None,
            desired_state_revision: None,
            latency_ms: Some(22),
            alive: true,
            tested_at: "2026-06-29T00:00:00Z".to_owned(),
            message: None,
        },
        NodeLatencyWrite {
            job_id: None,
            target: "fixture".into(),
            families: vec![
                serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10}),
            ],
            node_id: 3,
            node_link: "socks://127.0.0.1:1082#three".to_owned(),
            probe_generation: None,
            desired_state_revision: None,
            latency_ms: Some(33),
            alive: true,
            tested_at: "2026-06-29T00:00:00Z".to_owned(),
            message: None,
        },
    ];

    let (written, alive) = write_node_latency_results(&mut conn, &results).unwrap();

    assert_eq!((written, alive), (1, 1));
    let orphan_rows: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM node_latency_results WHERE node_id IN (?1, ?2)",
            params![2_i64, 3_i64],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(orphan_rows, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn write_node_latency_results_batches_large_sets() {
    let (dir, state) = temp_state("write-batched");
    let mut conn = open_state_connection(&state).unwrap();
    let total = NODE_LATENCY_DB_WRITE_BATCH_SIZE + 7;
    let changed_node_id = i64::try_from(total).unwrap();
    let mut results = Vec::with_capacity(total);
    for id in 1..=changed_node_id {
        let link = format!("socks://127.0.0.1:{}#node-{id}", 10_000_i64 + id);
        insert_latency_probe_node(&conn, id, &link);
        results.push(NodeLatencyWrite {job_id:None,target:"fixture".into(),families:vec![serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10})],
            node_id: id,
            node_link: link,
            probe_generation: None,
            desired_state_revision: None,
            latency_ms: Some(id),
            alive: true,
            tested_at: "2026-07-10T00:00:00Z".to_owned(),
            message: None,
        });
    }
    conn.execute(
        "UPDATE nodes SET link = ?1 WHERE id = ?2",
        params!["socks://127.0.0.1:29999#changed-node", changed_node_id],
    )
    .unwrap();

    let (written, alive) = write_node_latency_results(&mut conn, &results).unwrap();

    assert_eq!((written, alive), (total - 1, total - 1));
    let stored_rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM node_latency_results", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(stored_rows, i64::try_from(total - 1).unwrap());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn latency_finalizing_keeps_slot_until_terminal_commit() {
    use control_api::subscription::{LatencyAdmission, LatencyRequest};
    let (dir, state) = temp_state("finalizing");
    let conn = open_state_connection(&state).unwrap();
    insert_latency_probe_node(&conn, 1, "socks://127.0.0.1:1#a");
    let jobs = LatencyJobManager::default();
    let parse = |key: &str| {
        LatencyRequest::parse(
            json!({"scope":"all","client_request_id":key})
                .to_string()
                .as_bytes(),
        )
        .unwrap()
    };
    let LatencyAdmission::Start(job, _) = jobs.admit(&state, 1, parse("a")).unwrap() else {
        panic!()
    };
    jobs.mark_running(job.id());
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    thread::scope(|scope| {
        let ending = scope.spawn(|| jobs.finish(job.id(), &state, Some("fixture exit".into())));
        let start = Instant::now();
        while jobs.current_value()["status"] != "finalizing" {
            assert!(start.elapsed() < Duration::from_secs(1));
            thread::yield_now();
        }
        let snapshot = jobs.request_cancel(job.id()).unwrap().to_value();
        assert_eq!(snapshot["status"], "finalizing");
        assert!(!job.cancellation().is_requested());
        assert!(matches!(
            jobs.admit(&state, 1, parse("b")).unwrap(),
            LatencyAdmission::Conflict("job_busy", _)
        ));
        assert!(!ending.is_finished());
        conn.execute_batch("COMMIT").unwrap();
        assert!(!ending.join().unwrap());
    });
    assert_eq!(jobs.current_value()["status"], "failed");
    assert!(matches!(
        jobs.admit(&state, 1, parse("b")).unwrap(),
        LatencyAdmission::Start(..)
    ));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn latency_scopes_snapshot_materialized_members_beyond_preview() {
    use control_api::subscription::{LatencyAdmission, LatencyRequest};
    let (dir, state) = temp_state("scopes");
    let conn = open_state_connection(&state).unwrap();
    conn.execute_batch(
        "INSERT INTO groups(id,name,policy) VALUES(11,'fixture','min');
        INSERT INTO subscriptions(id,link) VALUES(81,'https://example.invalid/local');
        INSERT INTO group_subscriptions(group_id,subscription_id) VALUES(11,81);",
    )
    .unwrap();
    for i in 1..=10 {
        insert_latency_probe_node(&conn, i, &format!("socks://127.0.0.1:{}#n{i}", 1100 + i));
    }
    conn.execute_batch(
        "UPDATE nodes SET subscription_id=81 WHERE id<=7;
        INSERT INTO group_nodes(group_id,node_id) VALUES(11,8)",
    )
    .unwrap();
    let jobs = LatencyJobManager::default();
    for (request, total) in [
        (
            json!({"scope":"group","group_id":11,"client_request_id":"g"}),
            8,
        ),
        (
            json!({"scope":"subscription","subscription_id":81,"client_request_id":"s"}),
            7,
        ),
        (json!({"scope":"all","client_request_id":"a"}), 10),
    ] {
        let request = LatencyRequest::parse(request.to_string().as_bytes()).unwrap();
        let LatencyAdmission::Start(job, nodes) = jobs.admit(&state, 1, request).unwrap() else {
            panic!()
        };
        assert_eq!(nodes.len(), total);
        jobs.request_cancel(job.id()).unwrap();
        jobs.finish(job.id(), &state, None);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn latency_worker_interruption_keeps_confirmed_results_and_history() {
    use control_api::subscription::{LatencyAdmission, LatencyRequest, runtime_execution_identity};
    let (dir, state) = temp_state("partial");
    let mut conn = open_state_connection(&state).unwrap();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    for id in 1..=1000 {
        insert_latency_probe_node(
            &conn,
            id,
            &format!("socks://127.0.0.1:{}#fixture", id + 2000),
        );
    }
    conn.execute_batch("INSERT INTO node_latency_results(node_id,latency_ms,alive,tested_at,updated_at) VALUES(401,142,1,'history','history');COMMIT").unwrap();
    let jobs = Arc::new(LatencyJobManager::default());
    let req = LatencyRequest::parse(br#"{"scope":"all","client_request_id":"partial"}"#).unwrap();
    let LatencyAdmission::Start(job, nodes) = jobs.admit(&state, 1, req).unwrap() else {
        panic!()
    };
    let id = job.id();
    control_api::subscription::run_latency_job(
        id,
        job.cancellation(),
        jobs.clone(),
        &state,
        nodes,
        |_, nodes| {
            let snapshots=nodes.iter().take(400).map(|node|json!({
            "linkHash":runtime_link_hash(&node.link),"executionIdentity":runtime_execution_identity(&node.link),
            "targetIdentity":"fixture","latencyMs":11,"checkedAtUnix":123,"alive":true,
            "familyResults":[{"family":"ipv4","networkDimension":"tcp4","probeType":"tcp","alive":true,"latencyMs":11},
                             {"family":"ipv6","networkDimension":"tcp6","probeType":"tcp","alive":false,"latencyMs":null}]
        })).collect::<Vec<_>>();
            let mut rows = RuntimeNodeLatencyIndex::new(nodes)
                .results_for_snapshots(&snapshots)
                .0;
            for row in &mut rows {
                row.job_id = Some(id);
            }
            jobs.mark_progress(id, rows.len(), rows.len());
            for batch in rows.chunks(NODE_LATENCY_DB_WRITE_BATCH_SIZE) {
                jobs.persist_latency_batch(id, &mut conn, batch)?;
            }
            Err(io::Error::other("injected helper exit"))
        },
        || panic!("success callback on failure"),
    );
    let v = jobs.current_value();
    assert_eq!(v["status"], "failed");
    assert_eq!(v["completed"], 400);
    assert_eq!(v["saved"], 400);
    assert_eq!(v["failed"], 0);
    assert_eq!(v["unfinished"], 600);
    assert_eq!(v["unfinished_ids"].as_array().unwrap().len(), 600);
    let (events, terminal) = jobs.latency_events(id, 1).unwrap();
    assert!(terminal);
    assert!(events.len() < 10);
    let mut result_count = 0;
    for (i, event) in events.iter().enumerate() {
        assert_eq!(event["event_seq"], i + 2);
        assert_eq!(event["event_seq"], event["progress"]["snapshot_seq"]);
        result_count += event["delta_results"].as_array().unwrap().len();
        assert!(!event.to_string().contains("127.0.0.1"));
    }
    assert_eq!(result_count, 400);
    assert_eq!(events.last().unwrap()["progress"], v);
    assert!(jobs.latency_events(id + 1, 1).is_none());
    assert!(jobs.latency_events(id, 500).is_none());
    assert!(
        jobs.latency_events(id, v["snapshot_seq"].as_u64().unwrap())
            .unwrap()
            .0
            .is_empty()
    );
    let data = list_stored_node_latencies_value(&state).unwrap();
    assert_eq!(
        data["items"][0]["familyResults"].as_array().unwrap().len(),
        2
    );
    assert_eq!(data["items"][400]["latencyMs"], 142);
    assert_eq!(
        conn.query_row(
            "SELECT count(*) FROM latency_job_members WHERE success IS NULL",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        600
    );
    let restart = LatencyJobManager::default();
    assert_eq!(restart.lookup(&state, 1, Some("partial"), None).unwrap(), v);
    conn.execute_batch("UPDATE nodes SET link='socks://127.0.0.1:40000#changed' WHERE id=401;DELETE FROM nodes WHERE id=402;").unwrap();
    let resume = |ids: Vec<i64>| {
        LatencyRequest::parse(json!({"client_request_id":"resume","scope":"selected","source_job_id":id.to_string(),"ids":ids}).to_string().as_bytes()).unwrap()
    };
    assert!(restart.admit(&state, 1, resume(vec![1, 401, 402])).is_err());
    let LatencyAdmission::Start(next, selected) = restart
        .admit(&state, 1, resume(vec![1, 401, 402, 403]))
        .unwrap()
    else {
        panic!()
    };
    assert_ne!(next.id(), id);
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].id, 403);
    let recovered = LatencyJobManager::default()
        .lookup(&state, 1, None, None)
        .unwrap();
    assert_eq!(recovered["status"], "failed");
    assert_eq!(recovered["unfinished_ids"], json!([403]));
    assert_eq!(recovered["recovered"], true);
    fs::remove_dir_all(dir).unwrap();
}
