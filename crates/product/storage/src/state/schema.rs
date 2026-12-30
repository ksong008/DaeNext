use super::*;
mod fixed_sources;
pub(super) use fixed_sources::{fixed_sources_ready, migrate_fixed_sources};

// Also installed for existing v6 databases, without rewriting diagnostic history.
pub(super) fn ensure_latency_schema(conn: &Connection) -> io::Result<()> {
    conn.execute_batch(r#"
        CREATE TABLE IF NOT EXISTS node_latency_dimensions(
        node_id INTEGER NOT NULL, target TEXT NOT NULL CHECK(length(target)>0),
        family TEXT NOT NULL CHECK(family IN ('ipv4','ipv6')),
        probe_type TEXT NOT NULL CHECK(probe_type IN ('tcp','http','udp')),
        latency_ms INTEGER, alive INTEGER NOT NULL, tested_at TEXT NOT NULL,
        last_success_ms INTEGER, last_success_at TEXT,
        PRIMARY KEY(node_id,target,family,probe_type));
        CREATE TRIGGER IF NOT EXISTS remove_latency_dimensions AFTER DELETE ON node_latency_results
        BEGIN DELETE FROM node_latency_dimensions WHERE node_id=OLD.node_id; END;
        CREATE TRIGGER IF NOT EXISTS remove_node_diagnostics AFTER DELETE ON nodes
        BEGIN DELETE FROM node_latency_results WHERE node_id=OLD.id;
        DELETE FROM node_latency_dimensions WHERE node_id=OLD.id; END;
        CREATE TABLE IF NOT EXISTS latency_jobs(
        id INTEGER PRIMARY KEY AUTOINCREMENT, caller INTEGER NOT NULL, request_key TEXT NOT NULL, digest TEXT NOT NULL,
        request TEXT NOT NULL, snapshot TEXT NOT NULL DEFAULT '{}', ended INTEGER, UNIQUE(caller,request_key));
        CREATE TABLE IF NOT EXISTS latency_job_members(job_id INTEGER NOT NULL REFERENCES latency_jobs(id) ON DELETE CASCADE,
        node_id INTEGER NOT NULL, identity TEXT NOT NULL, success INTEGER, PRIMARY KEY(job_id,node_id));
        CREATE INDEX IF NOT EXISTS latency_jobs_ended ON latency_jobs(ended);
        "#).map_err(sqlite_io_error)?;
    ensure_table_column(conn, "node_latency_dimensions", "status", "TEXT")?;
    ensure_table_column(conn, "node_latency_dimensions", "error_kind", "TEXT")?;
    ensure_table_column(conn, "node_latency_dimensions", "diagnostic", "TEXT")
}
pub(super) fn latency_schema_ready(conn: &Connection) -> io::Result<bool> {
    conn.query_row("SELECT count(*)=3 AND (SELECT count(*) FROM pragma_table_info('node_latency_dimensions') WHERE name IN ('status','error_kind','diagnostic'))=3 FROM sqlite_master WHERE type='table' AND name IN ('node_latency_dimensions','latency_jobs','latency_job_members')",[],|row|row.get(0)).map_err(sqlite_io_error)
}

pub fn apply_state_schema(conn: &Connection) -> io::Result<()> {
    conn.execute_batch(
        r#"
        PRAGMA foreign_keys = OFF;
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            jwt_secret TEXT NOT NULL,
            json_storage TEXT NOT NULL DEFAULT '{}',
            avatar TEXT NULL,
            name TEXT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);

        CREATE TABLE IF NOT EXISTS configs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL DEFAULT '',
            global TEXT NOT NULL,
            selected INTEGER NOT NULL DEFAULT 0,
            version INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS dns (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL DEFAULT '',
            dns TEXT NOT NULL,
            selected INTEGER NOT NULL DEFAULT 0,
            version INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS routings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL DEFAULT '',
            routing TEXT NOT NULL,
            selected INTEGER NOT NULL DEFAULT 0,
            version INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS subscriptions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            updated_at TEXT NOT NULL DEFAULT '',
            link TEXT NOT NULL,
            cron_exp TEXT DEFAULT '10 */6 * * *',
            cron_enable INTEGER DEFAULT 1,
            status TEXT NOT NULL DEFAULT '',
            info TEXT NOT NULL DEFAULT '',
            tag TEXT UNIQUE,
            use_proxy INTEGER NOT NULL DEFAULT 0,
            fetch_dns TEXT,
            node_dns TEXT,
            exclude_keywords TEXT
        );
        CREATE TABLE IF NOT EXISTS nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            link TEXT NOT NULL,
            name TEXT NOT NULL,
            address TEXT NOT NULL,
            protocol TEXT NOT NULL,
            tag TEXT UNIQUE,
            subscription_id INTEGER NULL
        );
        CREATE INDEX IF NOT EXISTS idx_nodes_subscription_id ON nodes(subscription_id);
        CREATE TABLE IF NOT EXISTS groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            policy TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 0,
            system_id INTEGER NULL
        );
        CREATE TABLE IF NOT EXISTS group_nodes (
            group_id INTEGER NOT NULL,
            node_id INTEGER NOT NULL,
            binding_mode TEXT NOT NULL DEFAULT 'manual',
            source_subscription_id INTEGER NULL,
            PRIMARY KEY(group_id, node_id)
        );
        CREATE INDEX IF NOT EXISTS idx_group_nodes_node_id ON group_nodes(node_id);
        CREATE TABLE IF NOT EXISTS group_subscriptions (
            group_id INTEGER NOT NULL,
            subscription_id INTEGER NOT NULL,
            name_filter_regex TEXT NULL,
            PRIMARY KEY(group_id, subscription_id)
        );
        CREATE INDEX IF NOT EXISTS idx_group_subscriptions_subscription_id
            ON group_subscriptions(subscription_id);
        CREATE TABLE IF NOT EXISTS group_policy_params (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            key TEXT NOT NULL,
            value TEXT NOT NULL,
            group_id INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS systems (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            running INTEGER NOT NULL DEFAULT 0,
            running_config_version INTEGER NOT NULL DEFAULT 0,
            running_dns_version INTEGER NOT NULL DEFAULT 0,
            running_routing_version INTEGER NOT NULL DEFAULT 0,
            running_group_version_sum INTEGER NOT NULL DEFAULT 0,
            running_group_ids TEXT NOT NULL DEFAULT '',
            running_config_id INTEGER NULL,
            running_dns_id INTEGER NULL,
            running_routing_id INTEGER NULL,
            running_external_input_version INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS log_settings (
            id INTEGER PRIMARY KEY,
            max_entries INTEGER NOT NULL,
            max_bytes INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS node_latency_results (
            node_id INTEGER PRIMARY KEY,
            latency_ms INTEGER NULL,
            alive INTEGER NOT NULL,
            tested_at TEXT NOT NULL,
            message TEXT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS daed_product_metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS daed_schema_migrations (
            id TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL
        );
        DELETE FROM group_policy_params
            WHERE group_id IS NULL
               OR group_id NOT IN (SELECT id FROM groups);
        DELETE FROM group_nodes
            WHERE group_id NOT IN (SELECT id FROM groups)
               OR node_id NOT IN (SELECT id FROM nodes);
        DELETE FROM group_subscriptions
            WHERE group_id NOT IN (SELECT id FROM groups)
               OR subscription_id NOT IN (SELECT id FROM subscriptions);
        DELETE FROM node_latency_results
            WHERE node_id NOT IN (SELECT id FROM nodes);
        INSERT OR IGNORE INTO daed_schema_migrations(id, applied_at)
            VALUES('production-daed-product-schema', datetime('now'));
        INSERT OR IGNORE INTO daed_schema_migrations(id, applied_at)
            VALUES('production-local-product-surface', datetime('now'));
        INSERT OR IGNORE INTO log_settings(id, max_entries, max_bytes)
            VALUES(1, 10000, 52428800);
        "#,
    )
    .map_err(sqlite_io_error)?;
    conn.execute(
        "INSERT OR IGNORE INTO daed_product_metadata(key, value)
            VALUES('runtime_log_level', ?1)",
        params![DEFAULT_RUNTIME_LOG_LEVEL],
    )
    .map_err(sqlite_io_error)?;
    conn.execute(
        "INSERT OR IGNORE INTO daed_product_metadata(key, value)
            VALUES(?1, '0')",
        params![RUNTIME_EXTERNAL_INPUT_VERSION_METADATA_KEY],
    )
    .map_err(sqlite_io_error)?;
    ensure_subscription_option_columns(conn)?;
    ensure_latency_schema(conn)?;
    ensure_table_column(conn, "group_subscriptions", "name_filter_regex", "TEXT")?;
    ensure_table_column(conn, "group_subscriptions", "name_filter_json", "TEXT")?;
    ensure_table_column(
        conn,
        "subscriptions",
        "use_proxy",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    ensure_table_column(
        conn,
        "systems",
        "running_external_input_version",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    ensure_table_column(
        conn,
        "group_nodes",
        "binding_mode",
        "TEXT NOT NULL DEFAULT 'manual'",
    )?;
    ensure_table_column(
        conn,
        "group_nodes",
        "source_subscription_id",
        "INTEGER NULL",
    )?;
    conn.execute(
        "UPDATE group_nodes
         SET binding_mode = 'subscription',
             source_subscription_id = (
                 SELECT n.subscription_id FROM nodes n WHERE n.id = group_nodes.node_id
             )
         WHERE EXISTS (
             SELECT 1 FROM nodes n
             WHERE n.id = group_nodes.node_id AND n.subscription_id IS NOT NULL
         )",
        [],
    )
    .map_err(sqlite_io_error)?;
    ensure_table_column(
        conn,
        "groups",
        "subscription_scope",
        "TEXT NOT NULL DEFAULT 'selected'",
    )?;
    ensure_table_column(conn, "groups", "node_filter_json", "TEXT")?;
    ensure_table_column(conn, "groups", "fixed_issue", "TEXT")?;
    ensure_table_column(conn, "groups", "fixed_follow", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_table_column(conn, "group_nodes", "pending_warning", "TEXT")?;
    migrate_fixed_warnings(conn)?;
    ensure_table_column(conn, "group_nodes", "stable_identity", "TEXT")?;
    conn.execute_batch("
      CREATE TABLE IF NOT EXISTS group_subscription_exclusions(
       group_id INTEGER NOT NULL, subscription_id INTEGER NOT NULL,
       PRIMARY KEY(group_id,subscription_id));
      CREATE INDEX IF NOT EXISTS exclusions_by_source ON group_subscription_exclusions(subscription_id);
      CREATE VIEW IF NOT EXISTS effective_group_sources AS
        SELECT gs.group_id,gs.subscription_id,gs.name_filter_regex,gs.name_filter_json
        FROM group_subscriptions gs JOIN groups g ON g.id=gs.group_id
        WHERE g.subscription_scope='selected' AND g.policy!='fixed'
        UNION ALL
        SELECT g.id,s.id,gs.name_filter_regex,gs.name_filter_json
        FROM groups g CROSS JOIN subscriptions s
        LEFT JOIN group_subscriptions gs ON gs.group_id=g.id AND gs.subscription_id=s.id
        WHERE g.subscription_scope='all' AND g.policy!='fixed'
        AND NOT EXISTS (SELECT 1 FROM group_subscription_exclusions x WHERE x.group_id=g.id AND x.subscription_id=s.id);
      UPDATE groups SET fixed_issue='legacy_dynamic' WHERE policy='fixed' AND fixed_issue IS NULL AND EXISTS
        (SELECT 1 FROM group_subscriptions gs WHERE gs.group_id=groups.id);
      CREATE TRIGGER IF NOT EXISTS pool_remove_group AFTER DELETE ON groups BEGIN
       DELETE FROM group_subscription_exclusions WHERE group_id=OLD.id;
      END;
      CREATE TRIGGER IF NOT EXISTS legacy_fixed_policy AFTER UPDATE OF policy ON groups
          WHEN NEW.policy='fixed' AND EXISTS(SELECT 1 FROM group_subscriptions WHERE group_id=NEW.id)
          BEGIN UPDATE groups SET fixed_issue='legacy_dynamic' WHERE id=NEW.id; END;
      CREATE TRIGGER IF NOT EXISTS pin_removed BEFORE DELETE ON group_nodes
        WHEN EXISTS(SELECT 1 FROM groups WHERE id=OLD.group_id AND policy='fixed')
        BEGIN UPDATE groups SET fixed_issue='missing' WHERE id=OLD.group_id; END;
    ").map_err(sqlite_io_error)?;
    migrate_fixed_sources(conn)?;
    migrate_legacy_geodata_reload_pending(conn)?;
    conn.pragma_update(None, "user_version", STATE_SCHEMA_VERSION)
        .map_err(sqlite_io_error)?;
    Ok(())
}

fn migrate_legacy_geodata_reload_pending(conn: &Connection) -> io::Result<()> {
    let migration_id = "runtime-external-input-version-from-geodata-pending";
    let already_applied = conn
        .query_row(
            "SELECT 1 FROM daed_schema_migrations WHERE id = ?1",
            params![migration_id],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(sqlite_io_error)?
        .is_some();
    if already_applied {
        return Ok(());
    }
    let pending = conn
        .query_row(
            "SELECT value FROM daed_product_metadata WHERE key = ?1",
            params![LEGACY_GEODATA_RELOAD_PENDING_METADATA_KEY],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map(|value| matches!(value.as_deref(), Some("true") | Some("1")))
        .map_err(sqlite_io_error)?;
    if pending {
        conn.execute(
            "INSERT INTO daed_product_metadata(key, value)
             VALUES(?1, '1')
             ON CONFLICT(key) DO UPDATE SET value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)",
            params![RUNTIME_EXTERNAL_INPUT_VERSION_METADATA_KEY],
        )
        .map_err(sqlite_io_error)?;
        conn.execute(
            "INSERT OR REPLACE INTO daed_product_metadata(key, value)
             VALUES(?1, 'false')",
            params![LEGACY_GEODATA_RELOAD_PENDING_METADATA_KEY],
        )
        .map_err(sqlite_io_error)?;
    }
    conn.execute(
        "INSERT INTO daed_schema_migrations(id, applied_at) VALUES(?1, datetime('now'))",
        params![migration_id],
    )
    .map_err(sqlite_io_error)?;
    Ok(())
}

// Older databases can lack some of these nullable fields. Keep the database readable
// by the previous release without replaying unrelated v1 migrations.
pub(super) fn subscription_option_columns_ready(conn: &Connection) -> io::Result<bool> {
    conn.query_row(
        "SELECT COUNT(*) = 3 FROM pragma_table_info('subscriptions')
         WHERE name IN ('fetch_dns', 'node_dns', 'exclude_keywords')",
        [],
        |row| row.get(0),
    )
    .map_err(sqlite_io_error)
}

pub(super) fn ensure_subscription_option_columns(conn: &Connection) -> io::Result<()> {
    for field in ["fetch_dns", "node_dns", "exclude_keywords"] {
        ensure_table_column(conn, "subscriptions", field, "TEXT")?;
    }
    Ok(())
}

fn ensure_table_column(
    conn: &Connection,
    table: &str,
    column: &str,
    definition: &str,
) -> io::Result<()> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(sqlite_io_error)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(sqlite_io_error)?;
    for row in rows {
        if row.map_err(sqlite_io_error)? == column {
            return Ok(());
        }
    }
    conn.execute(
        &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
        [],
    )
    .map_err(sqlite_io_error)?;
    Ok(())
}

/// v5 stored newest-first history on groups. Only a live binding can inherit
/// its latest important automatic change. No event payload is copied wholesale.
fn migrate_fixed_warnings(conn: &Connection) -> io::Result<()> {
    let legacy: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('groups') WHERE name='fixed_changes')",
            [],
            |r| r.get(0),
        )
        .map_err(sqlite_io_error)?;
    if !legacy {
        return Ok(());
    }
    conn.execute_batch(
        "
        UPDATE group_nodes AS gn SET pending_warning=(
            SELECT json_object('changeId',lower(hex(randomblob(16))),
                    'updatedAt',json_extract(e.value,'$.at'),
                    'changedFields',json_extract(e.value,'$.fields'))
            FROM groups g, json_each(CASE WHEN json_valid(g.fixed_changes)
                                        THEN g.fixed_changes ELSE '[]' END) e
            WHERE g.id=gn.group_id AND g.policy='fixed' AND g.fixed_issue IS NULL
              AND e.type='object' AND json_extract(e.value,'$.manual')=0
              AND json_extract(e.value,'$.important')=1
              AND json_type(e.value,'$.at')='text' AND json_type(e.value,'$.fields')='array'
              AND NOT EXISTS(SELECT 1 FROM json_each(e.value,'$.fields') f WHERE f.type!='text'
                 OR f.value NOT IN ('protocol','auth','address','port','parameters'))
            ORDER BY e.key LIMIT 1
        ) WHERE group_id IN (SELECT id FROM groups WHERE policy='fixed');
        ALTER TABLE groups DROP COLUMN fixed_changes;
    ",
    )
    .map_err(sqlite_io_error)
}
