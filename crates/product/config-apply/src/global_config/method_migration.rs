use rusqlite::{Connection, params};
use serde_json::Value;
use std::{io, path::Path};

pub fn upgrade_check_method(raw: &str) -> Option<String> {
    if raw.contains("tcpCheckHttpMethod") || raw.contains("tcp_check_http_method") {
        if let Ok(Value::Object(mut object)) = serde_json::from_str(raw) {
            let mut changed = false;
            for key in ["tcpCheckHttpMethod", "tcp_check_http_method"] {
                if let Some(Value::String(method)) = object.get_mut(key)
                    && matches!(
                        method.as_str(),
                        "POST" | "PUT" | "PATCH" | "DELETE" | "CONNECT" | "OPTIONS" | "TRACE"
                    )
                {
                    *method = "HEAD".into();
                    changed = true;
                }
            }
            return changed.then(|| Value::Object(object).to_string());
        }
        return config::parser::migrate_tcp_check_method(raw);
    }
    None
}

pub fn migrate_check_methods(state: &Path) -> io::Result<()> {
    let mut conn = storage::open_state_connection(state)?;
    migrate(&mut conn).map_err(io::Error::other)
}

fn migrate(conn: &mut Connection) -> rusqlite::Result<()> {
    let transaction = conn.transaction()?;
    let changes = {
        let mut query=transaction.prepare("SELECT id,global FROM configs WHERE instr(global,'tcp_check_http_method')>0 OR instr(global,'tcpCheckHttpMethod')>0")?;
        let mut rows = query.query([])?;
        let mut changes = Vec::new();
        while let Some(row) = rows.next()? {
            let raw: String = row.get(1)?;
            if let Some(next) = upgrade_check_method(&raw) {
                changes.push((row.get::<_, i64>(0)?, next));
            }
        }
        changes
    };
    for (id, next) in changes {
        transaction.execute(
            "UPDATE configs SET global=?1, version=version+1 WHERE id=?2",
            params![next, id],
        )?;
    }
    transaction.commit()
}

#[cfg(test)]
#[path = "../../tests/unit/global_config/method_migration.rs"]
mod tests;
