use std::collections::BTreeSet;
use std::io;
use std::path::Path;

use ::storage::{
    bump_runtime_external_input_version_with_connection, open_state_connection, sqlite_io_error,
};
use ::subscription::{
    NodeListScope, ParsedNodeLink, StableNodeKey, get_node_value, get_node_value_with_connection,
    list_nodes_by_scope, list_nodes_value, parse_node_link, validate_mieru_node_link,
};
use config_apply::parse_boolish;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use web_server::{HttpRequest, HttpResponse, integer_array, json_body};

pub fn list_nodes(state: &Path, subscription_id: Option<i64>) -> HttpResponse {
    match list_nodes_value(state, subscription_id) {
        Ok(value) => HttpResponse::json(200, value),
        Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
    }
}

pub fn list_nodes_for_request(state: &Path, request: &HttpRequest) -> HttpResponse {
    let subscription_id = request
        .query
        .get("subscriptionId")
        .or_else(|| request.query.get("subscriptionID"))
        .and_then(|values| values.first())
        .and_then(|value| value.parse::<i64>().ok());
    let scope = if let Some(subscription_id) = subscription_id {
        NodeListScope::Subscription(subscription_id)
    } else {
        match request
            .query
            .get("independent")
            .and_then(|values| values.first())
            .and_then(|value| parse_boolish(value))
        {
            Some(false) => NodeListScope::SubscriptionBacked,
            _ => NodeListScope::Independent,
        }
    };
    match list_nodes_by_scope(state, scope) {
        Ok(value) => HttpResponse::json(200, value),
        Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
    }
}

pub fn get_node(state: &Path, id: i64) -> HttpResponse {
    match get_node_value(state, id) {
        Ok(Some(value)) => HttpResponse::json(200, value),
        Ok(None) => HttpResponse::json(404, json!({"error": "node not found"})),
        Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
    }
}

pub fn import_nodes(
    state: &Path,
    request: &HttpRequest,
    subscription_id: Option<i64>,
) -> HttpResponse {
    let body = match json_body(request) {
        Ok(body) => body,
        Err(err) => return HttpResponse::json(400, json!({"error": err})),
    };
    let args = body
        .get("args")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_else(|| std::slice::from_ref(&body));
    // Parse before acquiring the write transaction. The request owns all input strings.
    let prepared = args
        .iter()
        .map(|item| {
            let link = item.get("link").and_then(Value::as_str).unwrap_or_default();
            let tag = item.get("tag").and_then(Value::as_str);
            let parsed = if link.is_empty() {
                Err("link is required".to_owned())
            } else {
                validate_mieru_node_link(link)
                    .map_err(str::to_owned)
                    .map(|_| parse_node_link(link, tag))
            };
            (link, tag, parsed)
        })
        .collect::<Vec<_>>();
    let mut conn = match open_state_connection(state) {
        Ok(conn) => conn,
        Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
    };
    let tx = match conn.transaction() {
        Ok(tx) => tx,
        Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
    };
    let mut items = Vec::with_capacity(prepared.len());
    let mut inserted = Vec::new();
    for (link, tag, parsed) in prepared {
        let result = parsed.and_then(|parsed| {
            let stored = parsed.normalized_link.as_deref().unwrap_or(link);
            tx.prepare_cached(
                "INSERT INTO nodes(link, name, address, protocol, tag, subscription_id) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            ).and_then(|mut stmt| stmt.execute(params![
                stored, parsed.display_name, parsed.address, parsed.protocol, tag, subscription_id
            ])).map_err(|err| err.to_string())?;
            inserted.push((items.len(), tx.last_insert_rowid()));
            Ok(json!({"link": stored, "error": null, "node": null}))
        });
        items.push(
            result.unwrap_or_else(|error| json!({"link": link, "error": error, "node": null})),
        );
    }
    if !inserted.is_empty()
        && let Err(err) = bump_runtime_external_input_version_with_connection(&tx)
    {
        return HttpResponse::json(500, json!({"error": err.to_string()}));
    }
    if let Err(err) = tx.commit() {
        return HttpResponse::json(500, json!({"error": err.to_string()}));
    }
    for (index, id) in inserted {
        if let Ok(Some(node)) = get_node_value_with_connection(&conn, id) {
            items[index]["node"] = node;
        }
    }
    let mut response = json!({});
    response["items"] = Value::Array(items);
    HttpResponse::json(200, response)
}

pub fn update_node(state: &Path, request: &HttpRequest, id: i64) -> HttpResponse {
    let body = match json_body(request) {
        Ok(body) => body,
        Err(err) => return HttpResponse::json(400, json!({"error": err})),
    };
    let link = body.get("link").and_then(Value::as_str);
    if let Some(link) = link
        && let Err(error) = validate_mieru_node_link(link)
    {
        return HttpResponse::json(400, json!({"error": error}));
    }
    let mut conn = match open_state_connection(state) {
        Ok(conn) => conn,
        Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
    };
    let tag_present = body.get("tag").is_some();
    let tag = body.get("tag").and_then(Value::as_str);
    if let Some(link) = link {
        let parsed = parse_node_link(link, tag);
        let stored_link = parsed.normalized_link.as_deref().unwrap_or(link);
        let tx = match conn.transaction() {
            Ok(tx) => tx,
            Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
        };
        let previous_identity = match node_latency_identity(&tx, id) {
            Ok(value) => value,
            Err(err) => return HttpResponse::json(500, json!({"error": err.to_string()})),
        };
        let latency_identity_changed = previous_identity
            .as_ref()
            .map(|current| node_latency_identity_changed(current, &parsed))
            .unwrap_or(false);
        let changed = previous_identity
            .as_ref()
            .is_some_and(|v| v.link != stored_link);
        if changed || body.get("fixedConfirmation").is_some() {
            match ::subscription::confirm_pin_edit(
                &tx,
                id,
                stored_link,
                &parsed.protocol,
                &parsed.address,
                body["fixedConfirmation"].as_str(),
            ) {
                Ok(Some(warning)) => return HttpResponse::json(409, warning),
                Err(e) => return HttpResponse::json(500, json!({"error":e.to_string()})),
                Ok(None) => {}
            }
            if let Err(e) = ::subscription::bump_group_versions_for_nodes(&tx, &[id].into()) {
                return HttpResponse::json(500, json!({"error":e.to_string()}));
            }
        }
        let updated = tx.execute(
            "UPDATE nodes
             SET link = ?1,
                 name = ?2,
                 address = ?3,
                 protocol = ?4,
                 tag = CASE WHEN ?5 THEN ?6 ELSE tag END
             WHERE id = ?7",
            params![
                stored_link,
                parsed.display_name,
                parsed.address,
                parsed.protocol,
                tag_present,
                tag,
                id
            ],
        );
        match updated {
            Ok(0) => HttpResponse::json(404, json!({"error": "node not found"})),
            Ok(_) => {
                if latency_identity_changed
                    && let Err(err) = tx.execute(
                        "DELETE FROM node_latency_results WHERE node_id = ?1",
                        params![id],
                    )
                {
                    return HttpResponse::json(500, json!({"error": err.to_string()}));
                }
                if previous_identity
                    .as_ref()
                    .is_some_and(|current| current.link != stored_link)
                    && let Err(err) = bump_runtime_external_input_version_with_connection(&tx)
                {
                    return HttpResponse::json(500, json!({"error": err.to_string()}));
                }
                if let Err(err) = tx.commit() {
                    return HttpResponse::json(500, json!({"error": err.to_string()}));
                }
                get_node(state, id)
            }
            Err(err) => HttpResponse::json(400, json!({"error": err.to_string()})),
        }
    } else if tag_present {
        let updated = conn.execute("UPDATE nodes SET tag = ?1 WHERE id = ?2", params![tag, id]);
        match updated {
            Ok(0) => HttpResponse::json(404, json!({"error": "node not found"})),
            Ok(_) => get_node(state, id),
            Err(err) => HttpResponse::json(400, json!({"error": err.to_string()})),
        }
    } else {
        HttpResponse::json(400, json!({"error": "link or tag is required"}))
    }
}

#[derive(Clone, Debug)]
struct NodeLatencyIdentity {
    link: String,
    stable_key: StableNodeKey,
    address: String,
    protocol: String,
}

fn node_latency_identity(conn: &Connection, id: i64) -> io::Result<Option<NodeLatencyIdentity>> {
    conn.query_row(
        "SELECT link, address, protocol FROM nodes WHERE id = ?1",
        params![id],
        |row| {
            let link = row.get::<_, String>(0)?;
            Ok(NodeLatencyIdentity {
                link: link.clone(),
                stable_key: StableNodeKey::from_link(&link),
                address: row.get(1)?,
                protocol: row.get(2)?,
            })
        },
    )
    .optional()
    .map_err(sqlite_io_error)
}

fn node_latency_identity_changed(current: &NodeLatencyIdentity, next: &ParsedNodeLink) -> bool {
    current.stable_key != next.stable_key
        || current.address != next.address
        || current.protocol != next.protocol
}

pub fn delete_nodes(state: &Path, request: &HttpRequest) -> HttpResponse {
    let body = json_body(request).unwrap_or_else(|_| json!({}));
    let ids = integer_array(&body, "ids");
    match delete_nodes_transaction(state, ids) {
        Ok(removed) => HttpResponse::json(200, json!({"removed": removed})),
        Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
    }
}

pub fn delete_node_by_id(state: &Path, id: i64) -> HttpResponse {
    match delete_node(state, id) {
        Ok(removed) => HttpResponse::json(200, json!({"removed": removed})),
        Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
    }
}

pub fn delete_node(state: &Path, id: i64) -> io::Result<usize> {
    delete_nodes_transaction(state, [id])
}

fn delete_nodes_transaction(state: &Path, ids: impl IntoIterator<Item = i64>) -> io::Result<usize> {
    let ids = ids.into_iter().collect::<BTreeSet<_>>();
    if ids.is_empty() {
        return Ok(0);
    }
    let mut conn = open_state_connection(state)?;
    let tx = conn.transaction().map_err(sqlite_io_error)?;
    let mut removed = 0_usize;
    ::subscription::bump_group_versions_for_nodes(&tx, &ids)?;
    for id in ids {
        tx.execute("DELETE FROM group_nodes WHERE node_id = ?1", params![id])
            .map_err(sqlite_io_error)?;
        tx.execute(
            "DELETE FROM node_latency_results WHERE node_id = ?1",
            params![id],
        )
        .map_err(sqlite_io_error)?;
        removed += tx
            .execute("DELETE FROM nodes WHERE id = ?1", params![id])
            .map_err(sqlite_io_error)?;
    }
    if removed > 0 {
        bump_runtime_external_input_version_with_connection(&tx)?;
    }
    tx.commit().map_err(sqlite_io_error)?;
    Ok(removed)
}
