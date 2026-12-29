use super::*;

fn fixture() -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "daed-pool-{}-{}",
        std::process::id(),
        fastrand::u64(..)
    ));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("state.db");
    ensure_state_schema(&path).unwrap();
    (dir, path)
}

#[test]
fn pooled_metadata_observes_external_wal_commits_and_rejects_newer_versions() {
    let (dir, path) = fixture();
    set_metadata(&path, "external", "before").unwrap();
    assert_eq!(
        get_metadata(&path, "external").unwrap().as_deref(),
        Some("before")
    );
    let external = open_state_connection(&path).unwrap();
    set_metadata_with_connection(&external, "external", "after").unwrap();
    assert_eq!(
        get_metadata(&path, "external").unwrap().as_deref(),
        Some("after")
    );
    external
        .pragma_update(None, "user_version", STATE_SCHEMA_VERSION + 1)
        .unwrap();
    let before = fs::read(&path).unwrap();
    let wal = fs::read(connection::state_sidecar_path(&path, "-wal")).unwrap();
    assert_eq!(
        get_metadata(&path, "external").unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    assert_eq!(fs::read(&path).unwrap(), before);
    assert_eq!(
        fs::read(connection::state_sidecar_path(&path, "-wal")).unwrap(),
        wal
    );
    drop(external);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pooled_metadata_reopens_replaced_inode_and_rejects_corruption() {
    let (dir, path) = fixture();
    set_metadata(&path, "value", "old").unwrap();
    let replacement = dir.join("replacement.db");
    let conn = open_initialized_state_connection(&replacement).unwrap();
    set_metadata_with_connection(&conn, "value", "new").unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    drop(conn);
    for suffix in ["-wal", "-shm"] {
        let _ = fs::remove_file(connection::state_sidecar_path(&path, suffix));
    }
    fs::rename(&replacement, &path).unwrap();
    assert_eq!(
        get_metadata(&path, "value").unwrap().as_deref(),
        Some("new")
    );
    let corrupt = dir.join("corrupt.db");
    fs::write(&corrupt, b"corrupted database").unwrap();
    for suffix in ["-wal", "-shm"] {
        let _ = fs::remove_file(connection::state_sidecar_path(&path, suffix));
    }
    fs::rename(corrupt, &path).unwrap();
    assert!(get_metadata(&path, "value").is_err());
    assert_eq!(fs::read(&path).unwrap(), b"corrupted database");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pooled_metadata_serializes_parallel_transactions_and_read_only_copy_includes_wal() {
    let (dir, path) = fixture();
    std::thread::scope(|scope| {
        for index in 0..8 {
            let path = &path;
            scope.spawn(move || set_metadata(path, &format!("key-{index}"), "committed").unwrap());
        }
    });
    let before = fs::read(connection::state_sidecar_path(&path, "-shm")).unwrap();
    let snapshot = open_state_connection_read_only(&path).unwrap();
    let count: i64 = snapshot
        .query_row(
            "SELECT COUNT(*) FROM daed_product_metadata WHERE key LIKE 'key-%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 8);
    drop(snapshot);
    assert_eq!(
        fs::read(connection::state_sidecar_path(&path, "-shm")).unwrap(),
        before
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn v2_upgrades_filters_and_optional_subscription_dns_atomically_even_on_cached_connections() {
    let (dir, path) = fixture();
    let external = open_state_connection(&path).unwrap();
    external
        .execute_batch(
            "INSERT INTO subscriptions (link,tag) VALUES ('fixture', 'original');
         ALTER TABLE subscriptions DROP COLUMN fetch_dns;
         ALTER TABLE subscriptions DROP COLUMN node_dns;
         INSERT INTO groups(id,name,policy) VALUES (1,'asia','min');
         INSERT INTO group_subscriptions(group_id,subscription_id,name_filter_regex)
            SELECT 1,id,'(?i)HK' FROM subscriptions;
         DROP VIEW effective_group_sources;
         DROP TRIGGER legacy_fixed_policy;
         DROP TRIGGER pin_removed;
         DROP TRIGGER pool_remove_group;
         DROP TABLE group_subscription_exclusions;
         ALTER TABLE groups DROP COLUMN fixed_issue;
         ALTER TABLE groups DROP COLUMN node_filter_json;
         ALTER TABLE groups DROP COLUMN subscription_scope;
         ALTER TABLE group_nodes DROP COLUMN stable_identity;
         ALTER TABLE group_subscriptions DROP COLUMN name_filter_json;
         PRAGMA user_version=2;",
        )
        .unwrap();
    assert_eq!(state_schema_version(&external).unwrap(), 2);
    assert!(ensure_state_schema_with_precommit_failure(&path).is_err());
    let count: i64 = external.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('subscriptions') WHERE name IN ('fetch_dns', 'node_dns')",
        [], |row| row.get(0)
    ).unwrap();
    assert_eq!(count, 0);
    ensure_state_schema(&path).unwrap();
    let original: (String, Option<String>, Option<String>) = external
        .query_row(
            "SELECT tag,fetch_dns,node_dns FROM subscriptions WHERE link='fixture'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(original, ("original".to_owned(), None, None));
    external
        .execute_batch(
            "UPDATE subscriptions SET node_dns='192.0.2.1:53';
         ALTER TABLE subscriptions DROP COLUMN fetch_dns;",
        )
        .unwrap();
    ensure_state_schema(&path).unwrap();
    ensure_state_schema(&path).unwrap();
    let retained: bool = external
        .query_row(
            "SELECT fetch_dns IS NULL AND node_dns='192.0.2.1:53' FROM subscriptions",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(retained);
    assert_eq!(
        state_schema_version(&external).unwrap(),
        STATE_SCHEMA_VERSION
    );
    assert!(external.query_row("SELECT name_filter_regex='(?i)HK' AND name_filter_json IS NULL FROM group_subscriptions WHERE group_id=1",[],|r|r.get::<_,bool>(0)).unwrap());
    drop(external);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn v4_fixed_groups_migrate_as_strict_and_keep_their_snapshot() {
    let (dir, path) = fixture();
    let db = open_state_connection(&path).unwrap();
    db.execute_batch("ALTER TABLE groups DROP COLUMN fixed_follow;
        ALTER TABLE group_nodes DROP COLUMN pending_warning;
        INSERT INTO groups(id,name,policy,version) VALUES(1,'old','fixed',5);
        INSERT INTO subscriptions(id,link) VALUES(1,'source');
        INSERT INTO nodes(id,name,link,address,protocol,subscription_id) VALUES(1,'HK','demo','192.0.2.1','trojan',1);
        INSERT INTO group_nodes(group_id,node_id,source_subscription_id,stable_identity) VALUES(1,1,1,'v1:fixture');
        PRAGMA user_version=4;").unwrap();
    drop(db);
    ensure_state_schema(&path).unwrap();
    let db = open_state_connection(&path).unwrap();
    assert_eq!(state_schema_version(&db).unwrap(), STATE_SCHEMA_VERSION);
    let row = db.query_row("SELECT g.fixed_follow,gn.pending_warning,g.version,gn.stable_identity FROM groups g JOIN group_nodes gn ON gn.group_id=g.id",[],|r|Ok((r.get::<_,bool>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,i64>(2)?,r.get::<_,String>(3)?))).unwrap();
    assert_eq!(row, (false, None, 5, "v1:fixture".to_owned()));
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn v5_only_last_important_subscription_change_survives() {
    let (dir, path) = fixture();
    let db = open_state_connection(&path).unwrap();
    db.execute_batch("ALTER TABLE group_nodes DROP COLUMN pending_warning;
        ALTER TABLE groups ADD COLUMN fixed_changes TEXT NOT NULL DEFAULT '[]';
        INSERT INTO groups(id,name,policy,version,fixed_follow) VALUES(1,'old','fixed',5,1);
        INSERT INTO subscriptions(id,link) VALUES(1,'source');
        INSERT INTO nodes(id,name,link,address,protocol,subscription_id) VALUES(1,'HK','demo','192.0.2.1','trojan',1);
        INSERT INTO group_nodes(group_id,node_id,source_subscription_id,stable_identity) VALUES(1,1,1,'v1:fixture');
        PRAGMA user_version=5;").unwrap();
    let history = serde_json::json!([
        {"at":"time4","important":false,"manual":false,"fields":["address"]},
        {"at":"time3","important":true,"manual":true,"fields":["parameters"]},
        {"at":"time2","important":true,"manual":false,"fields":["auth"],"extra":"obsolete"},
        {"at":"time1","important":true,"manual":false,"fields":["protocol"]}
    ]);
    db.execute("UPDATE groups SET fixed_changes=?1", [history.to_string()])
        .unwrap();
    drop(db);
    ensure_state_schema(&path).unwrap();
    let db = open_state_connection(&path).unwrap();
    let raw: String = db
        .query_row("SELECT pending_warning FROM group_nodes", [], |r| r.get(0))
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(v["updatedAt"], "time2");
    assert_eq!(v["changedFields"], serde_json::json!(["auth"]));
    assert_eq!(v["changeId"].as_str().unwrap().len(), 32);
    assert_eq!(v.as_object().unwrap().len(), 3);
    assert!(db.prepare("SELECT fixed_changes FROM groups").is_err());
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn latency_v6_adds_dimension_tables_without_inventing_legacy_families() {
    let (dir, path) = fixture();
    {
        let conn = open_state_connection(&path).unwrap();
        conn.execute_batch("DROP TRIGGER remove_latency_dimensions;
            DROP TRIGGER remove_node_diagnostics;
            DROP TABLE node_latency_dimensions;
            DROP TABLE latency_job_members;DROP TABLE latency_jobs;
            INSERT INTO nodes(id,link,name,address,protocol) VALUES(17,'socks://127.0.0.1:1','fixture','127.0.0.1','socks');
            INSERT INTO node_latency_results(node_id,latency_ms,alive,tested_at,updated_at) VALUES(17,71,1,'legacy','legacy')").unwrap();
    }
    ensure_state_schema(&path).unwrap();
    let conn = open_state_connection(&path).unwrap();
    assert_eq!(
        conn.query_row(
            "SELECT latency_ms FROM node_latency_results WHERE node_id=17",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        71
    );
    assert_eq!(
        conn.query_row("SELECT COUNT(*) FROM node_latency_dimensions", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    for (family, proto) in [
        (None, Some("tcp")),
        (Some("ipv4"), None),
        (Some("ipv5"), Some("tcp")),
    ] {
        assert!(conn.execute("INSERT INTO node_latency_dimensions(node_id,target,family,probe_type,alive,tested_at) VALUES(17,'fixture',?,?,1,'now')",params![family,proto]).is_err());
    }
    drop(conn);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn fixed_migration_preserves_only_unambiguous_explicit_nodes() {
    let (dir, path) = fixture();
    let db = open_state_connection(&path).unwrap();
    db.execute_batch("INSERT INTO groups(id,name,policy) VALUES(1,'one','fixed'),(2,'multi','fixed'),(3,'none','fixed');
    INSERT INTO nodes(id,name,link,address,protocol,subscription_id) VALUES(1,'only','link1','','ss',1),(2,'other','link2','','ss',1);
    INSERT INTO subscriptions(id,link) VALUES(1,'source');
    INSERT INTO group_nodes(group_id,node_id) VALUES(1,1),(2,1);
    INSERT INTO group_subscriptions(group_id,subscription_id,name_filter_regex) VALUES(1,1,'only'),(2,1,NULL),(3,1,'only');
    PRAGMA user_version=5;").unwrap();
    assert!(ensure_state_schema_with_precommit_failure(&path).is_err());
    assert_eq!(
        db.query_row("SELECT count(*) FROM group_subscriptions", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        3
    );
    ensure_state_schema(&path).unwrap();
    let issue = |id: i64| {
        db.query_row("SELECT fixed_issue FROM groups WHERE id=?1", [id], |r| {
            r.get::<_, Option<String>>(0)
        })
        .unwrap()
    };
    assert_eq!(issue(1), None);
    assert_eq!(issue(2).as_deref(), Some("legacy_dynamic"));
    assert_eq!(issue(3).as_deref(), Some("legacy_dynamic"));
    assert_eq!(
        db.query_row(
            "SELECT node_id FROM group_nodes WHERE group_id=1",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    db.execute_batch("DELETE FROM nodes WHERE id=2;").unwrap();
    ensure_state_schema(&path).unwrap();
    assert_eq!(issue(2).as_deref(), Some("legacy_dynamic"));
    // Databases already marked by v6 must enter the same repair transaction.
    db.execute_batch("DELETE FROM daed_product_metadata WHERE key='fixed_source_review_v1'")
        .unwrap();
    ensure_state_schema(&path).unwrap();
    assert_eq!(issue(2), None);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}
