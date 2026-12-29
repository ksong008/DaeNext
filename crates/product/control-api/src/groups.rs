use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use ::storage::{open_state_connection, running_group_references_id, sqlite_io_error};
use ::subscription::*;
use config_apply::parse_boolish;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};
use service_base::{DEFAULT_PRODUCT_GROUP_NAME, DEFAULT_PRODUCT_GROUP_POLICY};
use web_server::{HttpRequest, HttpResponse, integer_array, json_body};

pub fn list_groups(
    state: &Path,
    request: &HttpRequest,
    runtime_selectors: Option<&BTreeMap<String, Value>>,
) -> HttpResponse {
    let result = if request_summary_enabled(request) {
        list_group_summaries_value_with_runtime_selection(
            state,
            runtime_selectors.unwrap_or(&BTreeMap::new()),
        )
    } else {
        list_groups_value(state)
    };
    match result {
        Ok(value) => HttpResponse::json(200, value),
        Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
    }
}

pub fn list_group_summaries_value_with_runtime_selection(
    state: &Path,
    runtime_selectors: &BTreeMap<String, Value>,
) -> io::Result<Value> {
    let conn = open_state_connection(state)?;
    ::subscription::list_group_summaries_batched(&conn, runtime_selectors)
}

fn request_summary_enabled(request: &HttpRequest) -> bool {
    request
        .query
        .get("summary")
        .and_then(|values| values.first())
        .and_then(|value| parse_boolish(value))
        .unwrap_or(false)
}

fn follow_setting(body: &Value, policy: &str) -> Result<Option<bool>, HttpResponse> {
    match body.get("followSubscriptionUpdates") {
        None => Ok(None),
        Some(Value::Bool(value)) if group_policy_is_fixed(policy) => Ok(Some(*value)),
        _ => Err(HttpResponse::json(
            400,
            json!({"error":"followSubscriptionUpdates requires a boolean and a fixed group"}),
        )),
    }
}

pub fn create_group(state: &Path, request: &HttpRequest) -> HttpResponse {
    let body = match json_body(request) {
        Ok(body) => body,
        Err(err) => return HttpResponse::json(400, json!({"error": err})),
    };
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_PRODUCT_GROUP_NAME);
    let policy = body
        .get("policy")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_PRODUCT_GROUP_POLICY);
    let policy = match validate_group_policy(policy) {
        Ok(policy) => policy,
        Err(err) => return HttpResponse::json(400, json!({"error": err})),
    };
    let follow = match follow_setting(&body, policy) {
        Ok(f) => f.unwrap_or(false),
        Err(e) => return e,
    };
    let node_ids = integer_array(&body, "nodeIds");
    let mut conn = match open_state_connection(state) {
        Ok(conn) => conn,
        Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
    };
    let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
    };
    if let Err(err) = tx.execute(
        "INSERT INTO groups(name, policy, version, fixed_follow) VALUES(?1, ?2, 0, ?3)",
        params![name, policy, follow],
    ) {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    let id = tx.last_insert_rowid();
    if let Err(err) = replace_group_policy_params(&tx, id, body.get("policyParams")) {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    if group_policy_is_fixed(policy)
        && node_ids.is_empty()
        && ::storage::pool::referenced(&tx).is_ok_and(|names| names.contains(name))
    {
        return HttpResponse::json(
            400,
            json!({"error":"referenced fixed group requires a node"}),
        );
    }
    if let Err(err) = apply_group_node_ids(&tx, id, &node_ids, true) {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    if let Err(err) = crate::group_filter_preview::initialize_group_bindings(&tx, id, &body) {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    if let Err(err) = tx.commit() {
        return HttpResponse::json(500, json!({"error": err.to_string()}));
    }
    get_group(state, id).with_status(201)
}

pub fn get_group(state: &Path, id: i64) -> HttpResponse {
    match get_group_value(state, id) {
        Ok(Some(value)) => HttpResponse::json(200, value),
        Ok(None) => HttpResponse::json(404, json!({"error": "group not found"})),
        Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
    }
}

pub fn update_group(state: &Path, request: &HttpRequest, id: i64) -> HttpResponse {
    let body = match json_body(request) {
        Ok(body) => body,
        Err(err) => return HttpResponse::json(400, json!({"error": err})),
    };
    let conn = match open_state_connection(state) {
        Ok(conn) => conn,
        Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
    };
    let policy = match body.get("policy").and_then(Value::as_str) {
        Some(policy) => match validate_group_policy(policy) {
            Ok(policy) => Some(policy),
            Err(err) => return HttpResponse::json(400, json!({"error": err})),
        },
        None => None,
    };
    let mut conn = conn;
    let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
    };
    if [
        "nodeFilter",
        "subscriptionScope",
        "excludedSubscriptionIds",
        "subscriptionIds",
        "bindings",
    ]
    .iter()
    .any(|k| body.get(*k).is_some())
    {
        return HttpResponse::json(
            400,
            json!({"error":"edit the subscription pool via the subscriptions endpoint"}),
        );
    }
    let (current_policy, version) = match tx
        .query_row("SELECT policy,version FROM groups WHERE id=?1", [id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })
        .optional()
    {
        Ok(Some(v)) => v,
        Ok(None) => return HttpResponse::json(404, json!({"error":"group not found"})),
        Err(e) => return HttpResponse::json(500, json!({"error":e.to_string()})),
    };
    if body
        .get("expectedVersion")
        .is_some_and(|v| v.as_i64() != Some(version))
    {
        return HttpResponse::json(
            409,
            json!({"error":"refresh the group before changing its policy"}),
        );
    }
    let follow = match follow_setting(&body, policy.unwrap_or(&current_policy)) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Some(name) = body.get("name").and_then(Value::as_str)
        && let Err(err) = tx.execute(
            "UPDATE groups SET name = ?1 WHERE id = ?2",
            params![name, id],
        )
    {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    if let Some(policy) = policy {
        if group_policy_is_fixed(policy) {
            let pin = body.get("fixedNodeId").and_then(Value::as_i64);
            if body.get("fixedNodeId").is_some() && pin.is_none() {
                return HttpResponse::json(400, json!({"error":"invalid fixedNodeId"}));
            }
            // Changing only the follow preference must never re-pin a stale choice.
            if (pin.is_some() || !group_policy_is_fixed(&current_policy))
                && let Err(e) = switch_fixed(&tx, id, pin, &body)
            {
                return HttpResponse::json(
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        409
                    } else {
                        400
                    },
                    json!({"error":e.to_string()}),
                );
            }
        } else if let Err(e) = tx.execute(
            "UPDATE groups SET fixed_issue=NULL,fixed_follow=0 WHERE id=?1",
            [id],
        ).and_then(|_| tx.execute("UPDATE group_nodes SET pending_warning=NULL WHERE group_id=?1 AND pending_warning IS NOT NULL",[id])) {
            return HttpResponse::json(500, json!({"error":e.to_string()}));
        }
        if let Err(err) = tx.execute(
            "UPDATE groups SET policy = ?1 WHERE id = ?2",
            params![policy, id],
        ) {
            return HttpResponse::json(400, json!({"error": err.to_string()}));
        }
    }
    if let Some(enabled) = follow
        && let Err(e) = tx.execute(
            "UPDATE groups SET fixed_follow=?1 WHERE id=?2",
            params![enabled, id],
        )
    {
        return HttpResponse::json(500, json!({"error":e.to_string()}));
    }
    if let Err(e) = tx.execute("UPDATE groups SET version=version+1 WHERE id=?1", [id]) {
        return HttpResponse::json(500, json!({"error":e.to_string()}));
    }
    if body.get("policyParams").is_some()
        && let Err(err) = replace_group_policy_params(&tx, id, body.get("policyParams"))
    {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    if let Err(err) = tx.commit() {
        return HttpResponse::json(500, json!({"error": err.to_string()}));
    }
    get_group(state, id)
}

fn switch_fixed(
    tx: &rusqlite::Connection,
    id: i64,
    pin: Option<i64>,
    body: &Value,
) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    let invalid = || {
        Error::new(
            ErrorKind::InvalidInput,
            "fixed group can match only one node. Select a direct node first",
        )
    };
    if let Some(nid) = pin {
        let version: i64 = tx
            .query_row("SELECT version FROM groups WHERE id=?1", [id], |r| r.get(0))
            .map_err(sqlite_io_error)?;
        let input = ::storage::current_runtime_external_input_version(tx)?;
        if body["expectedVersion"].as_i64() != Some(version)
            || body["expectedInputVersion"].as_i64() != Some(input)
        {
            return Err(Error::new(
                ErrorKind::AlreadyExists,
                "refresh the selection",
            ));
        }
        validate_group_node_ids_exist(tx, &[nid])?;
        tx.execute("DELETE FROM group_nodes WHERE group_id=?1", [id])
            .map_err(sqlite_io_error)?;
        tx.execute("DELETE FROM group_subscriptions WHERE group_id=?1", [id])
            .map_err(sqlite_io_error)?;
        ::storage::pool::Pool::default().store(tx, id)?;
        apply_group_node_ids(tx, id, &[nid], true)?;
    } else {
        let valid: bool = tx
            .query_row(
                "SELECT NOT EXISTS(SELECT 1 FROM group_subscriptions WHERE group_id=?1)
             AND (SELECT count(*) FROM group_nodes WHERE group_id=?1)=1",
                [id],
                |r| r.get(0),
            )
            .map_err(sqlite_io_error)?;
        if !valid || ::storage::pool::Pool::read(tx, id)? != Default::default() {
            return Err(invalid());
        }
    }
    pin_selection(tx, id)
}

pub fn delete_group(state: &Path, id: i64) -> HttpResponse {
    let conn = match open_state_connection(state) {
        Ok(conn) => conn,
        Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
    };
    match running_group_references_id(&conn, id) {
        Ok(true) => {
            return HttpResponse::json(400, json!({"error": "running group cannot be deleted"}));
        }
        Ok(false) => {}
        Err(err) => return HttpResponse::json(400, json!({"error": err.to_string()})),
    }
    if let Err(err) = conn.execute(
        "DELETE FROM group_policy_params WHERE group_id = ?1",
        params![id],
    ) {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    if let Err(err) = conn.execute("DELETE FROM group_nodes WHERE group_id = ?1", params![id]) {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    if let Err(err) = conn.execute(
        "DELETE FROM group_subscriptions WHERE group_id = ?1",
        params![id],
    ) {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    match conn.execute("DELETE FROM groups WHERE id = ?1", params![id]) {
        Ok(removed) => HttpResponse::json(200, json!({"removed": removed})),
        Err(err) => HttpResponse::json(400, json!({"error": err.to_string()})),
    }
}

pub fn update_group_nodes(state: &Path, request: &HttpRequest, id: i64, add: bool) -> HttpResponse {
    let body = match json_body(request) {
        Ok(v) => v,
        Err(e) => return HttpResponse::json(400, json!({"error":e})),
    };
    let ids = integer_array(&body, "nodeIds");
    let result = (|| -> std::io::Result<()> {
        let mut conn = open_state_connection(state)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_io_error)?;
        if tx
            .query_row("SELECT policy='fixed' FROM groups WHERE id=?1", [id], |r| {
                r.get::<_, bool>(0)
            })
            .map_err(sqlite_io_error)?
            && !add
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "replace the fixed node in one operation",
            ));
        }
        validate_group_node_ids_exist(&tx, &ids)?;
        apply_group_node_ids(&tx, id, &ids, add)?;
        tx.execute("UPDATE groups SET version=version+1 WHERE id=?1", [id])
            .map_err(sqlite_io_error)?;
        tx.commit().map_err(sqlite_io_error)
    })();
    if let Err(e) = result {
        return HttpResponse::json(400, json!({"error":e.to_string()}));
    }
    get_group(state, id)
}

pub fn replace_group_nodes(state: &Path, request: &HttpRequest, id: i64) -> HttpResponse {
    let body = match json_body(request) {
        Ok(body) => body,
        Err(err) => return HttpResponse::json(400, json!({"error": err})),
    };
    let mut node_ids = integer_array(&body, "nodeIds");
    node_ids.sort_unstable();
    node_ids.dedup();
    let expected_version = body.get("expectedVersion").and_then(Value::as_i64);
    let mut conn = match open_state_connection(state) {
        Ok(conn) => conn,
        Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
    };
    let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
    };
    let current_version = match tx
        .query_row(
            "SELECT version FROM groups WHERE id = ?1",
            params![id],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(sqlite_io_error)
    {
        Ok(Some(version)) => version,
        Ok(None) => return HttpResponse::json(404, json!({"error": "group not found"})),
        Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
    };
    if expected_version.is_some_and(|expected| expected != current_version) {
        return HttpResponse::json(
            409,
            json!({
                "error": "group changed while its node selection was being edited",
                "code": "group_version_conflict",
                "currentVersion": current_version,
            }),
        );
    }
    if let Err(err) = validate_group_node_ids_exist(&tx, &node_ids) {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    if body
        .get("expectedInputVersion")
        .is_some_and(|v| ::storage::current_runtime_external_input_version(&tx).ok() != v.as_i64())
    {
        return HttpResponse::json(
            409,
            json!({"error":"subscription changed while selecting a node"}),
        );
    }
    let fixed = match tx.query_row("SELECT policy='fixed' FROM groups WHERE id=?1", [id], |r| {
        r.get::<_, bool>(0)
    }) {
        Ok(f) => f,
        Err(e) => return HttpResponse::json(500, json!({"error":e.to_string()})),
    };
    if fixed {
        if node_ids.len() != 1 {
            return HttpResponse::json(400, json!({"error":"select exactly one fixed node"}));
        }
        if let Err(e) = tx.execute("DELETE FROM group_subscriptions WHERE group_id=?1", [id]) {
            return HttpResponse::json(500, json!({"error":e.to_string()}));
        }
    }
    if let Err(err) = tx.execute("DELETE FROM group_nodes WHERE group_id = ?1", params![id]) {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    if let Err(err) = apply_group_node_ids(&tx, id, &node_ids, true) {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    if let Err(err) = tx.execute(
        "UPDATE groups SET version = version + 1 WHERE id = ?1",
        params![id],
    ) {
        return HttpResponse::json(400, json!({"error": err.to_string()}));
    }
    if let Err(err) = tx.commit() {
        return HttpResponse::json(500, json!({"error": err.to_string()}));
    }
    get_group(state, id)
}

pub fn update_group_subscriptions(
    state: &Path,
    request: &HttpRequest,
    id: i64,
    add: bool,
) -> HttpResponse {
    crate::group_filter_preview::modify_bindings(state, request, id, Some(add))
}

/// Acknowledge exactly the displayed event. The conditional update is the
/// concurrency boundary, independent of config and runtime revision counters.
pub fn acknowledge_fixed_warning(state: &Path, request: &HttpRequest, id: i64) -> HttpResponse {
    let body = match json_body(request) {
        Ok(body) => body,
        Err(err) => return HttpResponse::json(400, json!({"error":err})),
    };
    let Some(change) = body["changeId"]
        .as_str()
        .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return HttpResponse::json(400, json!({"error":"A valid changeId is required"}));
    };
    match open_state_connection(state).and_then(|db| clear_fixed_warning(&db, id, change)) {
        Ok(true) => HttpResponse::json(200, json!({"id":id,"pendingWarning":null})),
        Ok(false) => HttpResponse::json(
            409,
            json!({"code":"fixed_warning_changed","error":"Warning changed or cleared. Refresh the group."}),
        ),
        Err(e) => HttpResponse::json(500, json!({"error":e.to_string()})),
    }
}

fn clear_fixed_warning(db: &rusqlite::Connection, id: i64, change: &str) -> io::Result<bool> {
    db.execute(
        "UPDATE group_nodes SET pending_warning=NULL
        WHERE group_id=?1 AND pending_warning IS NOT NULL
          AND json_extract(pending_warning,'$.changeId')=?2
          AND EXISTS(SELECT 1 FROM groups WHERE id=?1 AND policy='fixed' AND fixed_issue IS NULL)",
        params![id, change],
    )
    .map(|n| n == 1)
    .map_err(sqlite_io_error)
}

#[cfg(test)]
#[path = "../tests/unit/groups.rs"]
mod tests;
