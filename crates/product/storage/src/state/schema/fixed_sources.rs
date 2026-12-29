//! Preserve a pre-pool explicit pin only when the old filters cannot
//! contribute a different node. Never infer a pin from a dynamic source.
use super::*;
use crate::name_filter::NameFilter;

const MIGRATED: &str = "fixed_source_review_v1";

pub(in crate::state) fn fixed_sources_ready(db: &Connection) -> io::Result<bool> {
    db.query_row("SELECT EXISTS(SELECT 1 FROM daed_product_metadata WHERE key=?1 AND value='1') OR NOT EXISTS(
        SELECT 1 FROM groups g WHERE policy='fixed' AND fixed_issue='legacy_dynamic'
        AND EXISTS(SELECT 1 FROM group_nodes WHERE group_id=g.id))",
        [MIGRATED], |r|r.get(0)).map_err(sqlite_io_error)
}

pub(in crate::state) fn migrate_fixed_sources(db: &Connection) -> io::Result<()> {
    if fixed_sources_ready(db)? {
        return Ok(());
    }
    // Evaluate once in the migration transaction. Do not unblock an
    // ambiguous choice on a later restart after a subscription changes.
    let mut stmt = db
        .prepare(
            "SELECT g.id,n.id FROM groups g
        JOIN group_nodes gn ON g.id=gn.group_id JOIN nodes n ON n.id=gn.node_id
        WHERE g.policy='fixed' AND g.fixed_issue='legacy_dynamic'
        AND g.subscription_scope='selected' AND g.node_filter_json IS NULL
        AND gn.pending_warning IS NULL AND gn.stable_identity IS NULL
        AND n.subscription_id IS gn.source_subscription_id AND trim(n.link)<>''
        AND (SELECT count(*) FROM group_nodes WHERE group_id=g.id)=1
        AND EXISTS(SELECT 1 FROM group_subscriptions WHERE group_id=g.id)",
        )
        .map_err(sqlite_io_error)?;
    let candidates = stmt
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
        .map_err(sqlite_io_error)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(sqlite_io_error)?;
    for (group, node) in candidates {
        if only_explicit_node(db, group, node)? {
            // Remove only the redundant dynamic bindings. The explicit
            // group_nodes record and its provenance remain unchanged.
            db.execute("DELETE FROM group_subscriptions WHERE group_id=?1", [group])
                .map_err(sqlite_io_error)?;
            db.execute(
                "UPDATE groups SET fixed_issue=NULL, version=version+1 WHERE id=?1",
                [group],
            )
            .map_err(sqlite_io_error)?;
        }
    }
    db.execute(
        "INSERT OR REPLACE INTO daed_product_metadata(key,value) VALUES(?1,'1')",
        [MIGRATED],
    )
    .map_err(sqlite_io_error)?;
    Ok(())
}

fn only_explicit_node(db: &Connection, group: i64, node: i64) -> io::Result<bool> {
    let mut sources=db.prepare("SELECT subscription_id,name_filter_regex,name_filter_json FROM group_subscriptions WHERE group_id=?1").map_err(sqlite_io_error)?;
    let mut nodes = db
        .prepare("SELECT name,protocol FROM nodes WHERE subscription_id=?1 AND id<>?2")
        .map_err(sqlite_io_error)?;
    let mut sources = sources.query([group]).map_err(sqlite_io_error)?;
    while let Some(row) = sources.next().map_err(sqlite_io_error)? {
        let id: i64 = row.get(0).map_err(sqlite_io_error)?;
        let Ok(rule) = NameFilter::read(row, 1) else {
            return Ok(false);
        };
        let Ok(filter) = rule.compile() else {
            return Ok(false);
        };
        let mut rows = nodes.query([id, node]).map_err(sqlite_io_error)?;
        while let Some(row) = rows.next().map_err(sqlite_io_error)? {
            let (name, proto): (String, String) = (
                row.get(0).map_err(sqlite_io_error)?,
                row.get(1).map_err(sqlite_io_error)?,
            );
            if filter.matches(&name, &proto) {
                return Ok(false);
            }
        }
    }
    Ok(true)
}
