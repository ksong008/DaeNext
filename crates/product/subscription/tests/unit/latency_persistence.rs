use super::*;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use storage::ensure_state_schema;

#[test]
fn poisoned_pending_results_survive_failed_flush_and_newer_results_win() {
    let queue = LatencyPersistenceQueue::default();
    let result = |node_id, latency_ms| NodeLatencyWrite {
        job_id: None,
        target: "fixture".into(),
        families: vec![
            serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10}),
        ],
        node_id,
        latency_ms: Some(latency_ms),
        node_link: format!("socks://127.0.0.1:1080#{node_id}"),
        probe_generation: None,
        desired_state_revision: None,
        alive: true,
        tested_at: "now".to_owned(),
        message: None,
    };
    queue.queue(&[result(1, 100), result(2, 200)]).unwrap();
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = queue.pending.lock().unwrap();
        panic!("injected persistence poison");
    }));
    assert_eq!(queue.pending_count(), 2);
    assert!(!queue.pending.is_poisoned());
    let fixture = FreshProductState::new("poison-persistence");
    let failed = queue.flush(&fixture.root);
    assert!(failed.error.is_some());
    assert_eq!(failed.pending, 2);
    let old = queue.take_pending().unwrap().into_values().collect();
    queue.queue(&[result(1, 10)]).unwrap();
    queue.restore_pending(old);
    let pending = queue.take_pending().unwrap();
    assert_eq!(pending[&1].latency_ms, Some(10));
    assert_eq!(pending[&2].latency_ms, Some(200));
}

struct FreshProductState {
    root: PathBuf,
    state: PathBuf,
}

impl FreshProductState {
    fn new(scope: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("dae-product-latency-{scope}-{}", fastrand::u64(..)));
        let state = root.join("state.db");
        ensure_state_schema(&state).unwrap();
        Self { root, state }
    }

    fn state(&self) -> &Path {
        &self.state
    }

    fn connection(&self) -> Connection {
        open_state_connection(&self.state).unwrap()
    }

    fn seed_selected_resources(&self) {
        self.connection()
            .execute_batch(
                "INSERT INTO configs(id, name, global, selected, version)
                         VALUES(1, 'fixture-global', 'global {}', 1, 1);
                     INSERT INTO dns(id, name, dns, selected, version)
                         VALUES(1, 'fixture-dns', 'dns {}', 1, 1);
                     INSERT INTO routings(id, name, routing, selected, version)
                         VALUES(1, 'fixture-routing', 'routing { fallback: direct }', 1, 1);",
            )
            .unwrap();
    }
}

impl Drop for FreshProductState {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn persistence_queue_keeps_only_the_latest_result_for_each_node() {
    let queue = LatencyPersistenceQueue::default();
    queue
        .queue(&[
            NodeLatencyWrite {job_id:None,target:"fixture".into(),families:vec![serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10})],
                node_id: 7,
                node_link: "socks://127.0.0.1:1080#old".to_owned(),
                probe_generation: Some(1),
                desired_state_revision: None,
                latency_ms: Some(100),
                alive: true,
                tested_at: "old".to_owned(),
                message: None,
            },
            NodeLatencyWrite {job_id:None,target:"fixture".into(),families:vec![serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10})],
                node_id: 7,
                node_link: "socks://127.0.0.1:1081#new".to_owned(),
                probe_generation: Some(2),
                desired_state_revision: None,
                latency_ms: Some(20),
                alive: true,
                tested_at: "new".to_owned(),
                message: None,
            },
        ])
        .unwrap();

    let pending = queue.take_pending().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[&7].node_link, "socks://127.0.0.1:1081#new");
    assert_eq!(pending[&7].latency_ms, Some(20));
}

#[test]
fn selected_state_results_cannot_outlive_their_job_in_the_retry_queue() {
    let fixture = FreshProductState::new("latency-persistence-selected-queue");
    fixture.seed_selected_resources();
    let revision =
        Arc::new(runtime_desired_state_revision_from_connection(&fixture.connection()).unwrap());
    let queue = LatencyPersistenceQueue::default();
    let error = queue
        .queue(&[NodeLatencyWrite {job_id:None,target:"fixture".into(),families:vec![serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10})],
            node_id: 1,
            node_link: "socks://127.0.0.1:1080#one".to_owned(),
            probe_generation: None,
            desired_state_revision: Some(revision),
            latency_ms: Some(11),
            alive: true,
            tested_at: "2026-07-23T00:00:00Z".to_owned(),
            message: None,
        }])
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(queue.pending_count(), 0);
}

#[test]
fn persistence_failure_keeps_results_pending_until_a_later_flush() {
    let fixture = FreshProductState::new("latency-persistence-pending");
    let conn = fixture.connection();
    conn.execute(
        "INSERT INTO nodes(id, link, name, address, protocol, tag, subscription_id)
             VALUES(1, 'socks://127.0.0.1:1080#one', 'one', '127.0.0.1', 'socks', NULL, NULL)",
        [],
    )
    .unwrap();
    conn.execute_batch(
        "CREATE TRIGGER reject_latency_persistence
             BEFORE INSERT ON node_latency_results
             BEGIN
                 SELECT RAISE(ABORT, 'injected latency persistence failure');
             END;",
    )
    .unwrap();
    drop(conn);

    let queue = LatencyPersistenceQueue::default();
    queue
        .queue(&[NodeLatencyWrite {job_id:None,target:"fixture".into(),families:vec![serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10})],
            node_id: 1,
            node_link: "socks://127.0.0.1:1080#one".to_owned(),
            probe_generation: None,
            desired_state_revision: None,
            latency_ms: Some(11),
            alive: true,
            tested_at: "now".to_owned(),
            message: None,
        }])
        .unwrap();
    let failed = queue.flush(fixture.state());
    assert_eq!(failed.pending, 1);
    assert!(
        failed
            .error
            .unwrap()
            .contains("injected latency persistence failure")
    );

    fixture
        .connection()
        .execute("DROP TRIGGER reject_latency_persistence", [])
        .unwrap();
    let flushed = queue.flush(fixture.state());
    assert_eq!(flushed.pending, 0);
    assert!(flushed.error.is_none());
    assert_eq!(
        fixture
            .connection()
            .query_row(
                "SELECT latency_ms FROM node_latency_results WHERE node_id = 1",
                [],
                |row| { row.get::<_, i64>(0) }
            )
            .unwrap(),
        11
    );
}

#[test]
fn stale_probe_generation_is_discarded_without_becoming_pending_again() {
    let fixture = FreshProductState::new("latency-persistence-generation");
    let conn = fixture.connection();
    conn.execute(
        "INSERT INTO nodes(id, link, name, address, protocol, tag, subscription_id)
             VALUES(1, 'socks://127.0.0.1:1080#one', 'one', '127.0.0.1', 'socks', NULL, NULL)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO daed_product_metadata(key, value) VALUES(?1, '2')",
        params![RUNTIME_PROBE_GENERATION_METADATA_KEY],
    )
    .unwrap();
    drop(conn);
    let queue = LatencyPersistenceQueue::default();
    queue
        .queue(&[NodeLatencyWrite {job_id:None,target:"fixture".into(),families:vec![serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10})],
            node_id: 1,
            node_link: "socks://127.0.0.1:1080#one".to_owned(),
            probe_generation: Some(1),
            desired_state_revision: None,
            latency_ms: Some(11),
            alive: true,
            tested_at: "2026-07-13T00:00:00Z".to_owned(),
            message: None,
        }])
        .unwrap();

    let stale = queue.flush(fixture.state());

    assert_eq!(stale.pending, 0);
    assert!(stale.error.is_none());
    assert_eq!(
        fixture
            .connection()
            .query_row("SELECT COUNT(*) FROM node_latency_results", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );

    queue
        .queue(&[NodeLatencyWrite {job_id:None,target:"fixture".into(),families:vec![serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10})],
            node_id: 1,
            node_link: "socks://127.0.0.1:1080#one".to_owned(),
            probe_generation: Some(2),
            desired_state_revision: None,
            latency_ms: Some(22),
            alive: true,
            tested_at: "2026-07-13T00:00:01Z".to_owned(),
            message: None,
        }])
        .unwrap();
    let current = queue.flush(fixture.state());
    assert_eq!(current.pending, 0);
    assert!(current.error.is_none());
    assert_eq!(
        fixture
            .connection()
            .query_row(
                "SELECT latency_ms FROM node_latency_results WHERE node_id = 1",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
        22
    );
}

#[test]
fn selected_state_results_require_stopped_runtime_and_matching_revision() {
    let fixture = FreshProductState::new("latency-persistence-selected-state");
    fixture.seed_selected_resources();
    let mut conn = fixture.connection();
    conn.execute(
        "INSERT INTO nodes(id, link, name, address, protocol, tag, subscription_id)
             VALUES(1, 'socks://127.0.0.1:1080#one', 'one', '127.0.0.1', 'socks', NULL, NULL)",
        [],
    )
    .unwrap();
    let revision = Arc::new(runtime_desired_state_revision_from_connection(&conn).unwrap());
    let result = |latency_ms| NodeLatencyWrite {
        job_id: None,
        target: "fixture".into(),
        families: vec![
            serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10}),
        ],
        node_id: 1,
        node_link: "socks://127.0.0.1:1080#one".to_owned(),
        probe_generation: None,
        desired_state_revision: Some(Arc::clone(&revision)),
        latency_ms: Some(latency_ms),
        alive: true,
        tested_at: "2026-07-23T00:00:00Z".to_owned(),
        message: None,
    };

    assert_eq!(
        write_node_latency_results(&mut conn, &[result(11)]).unwrap(),
        (1, 1)
    );
    conn.execute(
        "UPDATE dns SET version = version + 1 WHERE selected = 1",
        [],
    )
    .unwrap();
    assert_eq!(
        write_node_latency_results(&mut conn, &[result(22)]).unwrap(),
        (0, 0)
    );
    assert_eq!(
        conn.query_row(
            "SELECT latency_ms FROM node_latency_results WHERE node_id = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap(),
        11
    );

    let current_revision = Arc::new(runtime_desired_state_revision_from_connection(&conn).unwrap());
    conn.execute(
        "INSERT OR REPLACE INTO daed_product_metadata(key, value) VALUES(?1, '9')",
        params![RUNTIME_PROBE_GENERATION_METADATA_KEY],
    )
    .unwrap();
    let running_result = NodeLatencyWrite {
        job_id: None,
        target: "fixture".into(),
        families: vec![
            serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10}),
        ],
        desired_state_revision: Some(current_revision),
        ..result(33)
    };
    assert_eq!(
        write_node_latency_results(&mut conn, &[running_result]).unwrap(),
        (0, 0)
    );
}

#[test]
fn queued_write_becomes_stale_while_database_is_busy_and_is_not_retried_forever() {
    let fixture = FreshProductState::new("latency-persistence-stale-retry");
    let conn = fixture.connection();
    conn.execute(
        "INSERT INTO nodes(id, link, name, address, protocol, tag, subscription_id)
             VALUES(1, 'socks://127.0.0.1:1080#one', 'one', '127.0.0.1', 'socks', NULL, NULL)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO daed_product_metadata(key, value) VALUES(?1, '1')",
        params![RUNTIME_PROBE_GENERATION_METADATA_KEY],
    )
    .unwrap();
    conn.execute_batch(
        "CREATE TRIGGER reject_generation_latency
             BEFORE INSERT ON node_latency_results
             BEGIN
                 SELECT RAISE(ABORT, 'injected generation write failure');
             END;",
    )
    .unwrap();
    drop(conn);
    let queue = LatencyPersistenceQueue::default();
    queue
        .queue(&[NodeLatencyWrite {job_id:None,target:"fixture".into(),families:vec![serde_json::json!({"family":"ipv4","probeType":"tcp","networkDimension":"tcp4","alive":true,"latencyMs":10})],
            node_id: 1,
            node_link: "socks://127.0.0.1:1080#one".to_owned(),
            probe_generation: Some(1),
            desired_state_revision: None,
            latency_ms: Some(11),
            alive: true,
            tested_at: "2026-07-13T00:00:00Z".to_owned(),
            message: None,
        }])
        .unwrap();
    assert_eq!(queue.flush(fixture.state()).pending, 1);

    let conn = fixture.connection();
    conn.execute("DROP TRIGGER reject_generation_latency", [])
        .unwrap();
    conn.execute(
        "UPDATE daed_product_metadata SET value = '2' WHERE key = ?1",
        params![RUNTIME_PROBE_GENERATION_METADATA_KEY],
    )
    .unwrap();
    drop(conn);

    let flush = queue.flush(fixture.state());
    assert_eq!(flush.pending, 0);
    assert!(flush.error.is_none());
    assert_eq!(
        fixture
            .connection()
            .query_row("SELECT COUNT(*) FROM node_latency_results", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
        0
    );
}
