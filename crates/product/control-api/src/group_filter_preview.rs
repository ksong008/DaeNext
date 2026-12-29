//! Preview and mutation share one representation of the final binding set.
use ::storage::pool::Pool;
use ::storage::{
    current_runtime_external_input_version,
    name_filter::{Decision, NameFilter},
    open_state_connection, running_group_references_id, sqlite_io_error,
};
use ::subscription::{get_group_value_with_conn, group_policy_is_fixed};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde_json::{Value, json};
use service_base::decode_product_label;
use std::collections::{BTreeMap, HashSet};
use std::{io, path::Path};
use web_server::{HttpRequest, HttpResponse, json_body};

pub const GROUP_SUBSCRIPTION_FILTER_PREVIEW_PER_SUBSCRIPTION_SAMPLE_LIMIT: usize = 8;
pub const GROUP_SUBSCRIPTION_FILTER_PREVIEW_TOTAL_SAMPLE_LIMIT: usize = 64;
type Bindings = BTreeMap<i64, NameFilter>;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}
fn conflict() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "group or subscription changed; refresh the preview",
    )
}
fn respond(result: io::Result<Value>) -> HttpResponse {
    match result {
        Ok(v) if v["confirmationRequired"] == true => HttpResponse::json(409, v),
        Ok(v) => HttpResponse::json(200, v),
        Err(e) => {
            let status = match e.kind() {
                io::ErrorKind::InvalidInput => 400,
                io::ErrorKind::NotFound => 404,
                io::ErrorKind::AlreadyExists => 409,
                _ => 500,
            };
            HttpResponse::json(status, json!({"error":e.to_string()}))
        }
    }
}
fn keys(value: &Value, allowed: &[&str]) -> io::Result<()> {
    let obj = value
        .as_object()
        .ok_or_else(|| invalid("expected an object"))?;
    if let Some(field) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(invalid(format!(
            "unknown subscription filter field: {field}"
        )));
    }
    Ok(())
}
fn id(v: &Value) -> io::Result<i64> {
    v.as_i64()
        .or_else(|| v.as_str()?.parse().ok())
        .filter(|n| *n > 0)
        .ok_or_else(|| invalid("expected a positive integer id"))
}
pub(crate) fn parse_binding(v: &Value) -> io::Result<(i64, NameFilter)> {
    keys(v, &["subscriptionId", "nameFilterRegex", "nameFilter"])?;
    Ok((id(&v["subscriptionId"])?, NameFilter::parse(v)?))
}
fn array<'a>(value: &'a Value, key: &str) -> io::Result<&'a [Value]> {
    value[key]
        .as_array()
        .filter(|xs| xs.len() <= 512)
        .map(Vec::as_slice)
        .ok_or_else(|| invalid(format!("{key} must be an array with at most 512 items")))
}
fn parse(body: &Value, preview: bool, replace: bool) -> io::Result<Bindings> {
    if (body.get("subscriptionScope").is_some()
        || body.get("nodeFilter").is_some()
        || body.get("excludedSubscriptionIds").is_some())
        && body["filterVersion"] != 3
    {
        return Err(invalid("filterVersion 3 required for group rules"));
    }
    if replace && body["filterVersion"] == 3 && !body["subscriptionScope"].is_string() {
        return Err(invalid("subscriptionScope required"));
    }
    let mut out = Bindings::new();
    let mut allowed = vec!["filterVersion", "expectedVersion", "expectedInputVersion"];
    if preview {
        allowed.push("groupId")
    } else {
        allowed.push("confirmEmpty")
    }
    if replace {
        allowed.extend([
            "bindings",
            "subscriptionScope",
            "nodeFilter",
            "excludedSubscriptionIds",
        ]);
        keys(body, &allowed)?;
        if body["filterVersion"] != 2 && body["filterVersion"] != 3 {
            return Err(invalid("filterVersion 2 required"));
        }
        for binding in array(body, "bindings")? {
            let (sid, rule) = parse_binding(binding)?;
            if out.insert(sid, rule).is_some() {
                return Err(invalid("duplicate subscriptionId"));
            }
        }
    } else {
        allowed.extend(["subscriptionIds", "nameFilterRegex", "nameFilter"]);
        keys(body, &allowed)?;
        let rule = NameFilter::parse(body)?;
        if rule.extended() && body["filterVersion"] != 2 && body["filterVersion"] != 3 {
            return Err(invalid("filterVersion 2 required"));
        }
        for item in array(body, "subscriptionIds")? {
            out.insert(id(item)?, rule.clone());
        }
        if out.is_empty() {
            return Err(invalid("select a subscription"));
        }
    }
    if body.get("confirmEmpty").is_some_and(|v| !v.is_boolean()) {
        return Err(invalid("confirmEmpty must be a boolean"));
    }
    if body.get("filterVersion").is_some_and(|v| v != 2 && v != 3) {
        return Err(invalid("unsupported filterVersion"));
    }
    Ok(out)
}

struct Group {
    name: String,
    version: i64,
    fixed: bool,
    required: bool,
    direct: HashSet<i64>,
    rules: Bindings,
    pool: Pool,
}
impl Group {
    fn read(conn: &Connection, gid: i64) -> io::Result<Self> {
        let (name, policy, version) = conn
            .query_row(
                "SELECT name,policy,version FROM groups WHERE id=?1",
                [gid],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sqlite_io_error)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "group not found"))?;
        let required = running_group_references_id(conn, gid)?
            || storage::pool::referenced(conn)?.contains(&name);
        let mut statement=conn.prepare("SELECT n.id FROM group_nodes gn JOIN nodes n ON n.id=gn.node_id WHERE gn.group_id=?1
        AND NOT EXISTS (SELECT 1 FROM groups g WHERE g.id=gn.group_id AND g.policy='fixed' AND g.fixed_issue IS NOT NULL)").map_err(sqlite_io_error)?;
        let direct = statement
            .query_map([gid], |r| r.get(0))
            .map_err(sqlite_io_error)?
            .collect::<rusqlite::Result<_>>()
            .map_err(sqlite_io_error)?;
        let mut statement=conn.prepare("SELECT subscription_id,name_filter_regex,name_filter_json FROM group_subscriptions WHERE group_id=?1").map_err(sqlite_io_error)?;
        let rules = statement
            .query_map([gid], |r| Ok((r.get(0)?, NameFilter::read(r, 1)?)))
            .map_err(sqlite_io_error)?
            .collect::<rusqlite::Result<_>>()
            .map_err(sqlite_io_error)?;
        Ok(Self {
            name,
            fixed: group_policy_is_fixed(&policy),
            required,
            version,
            direct,
            rules,
            pool: Pool::read(conn, gid)?,
        })
    }
    fn issue(&self, count: usize) -> Option<&'static str> {
        if self.fixed && count > 1 {
            Some("fixed group can match only one node")
        } else {
            None
        }
    }
}

fn evaluate(
    conn: &Connection,
    proposed: &Bindings,
    group: Option<&Group>,
    sample: bool,
    pool: &Pool,
) -> io::Result<Value> {
    if group.is_some_and(|g| g.fixed) && (!proposed.is_empty() || *pool != Pool::default()) {
        return Err(invalid(
            "fixed group can match only one node. Select a direct node",
        ));
    }
    if pool.all() {
        for (sid, rule) in proposed {
            if pool.excluded_subscription_ids.contains(sid) {
                rule.compile()?;
            }
        }
    }
    let shared = pool.compile()?;
    let effective = pool.sources(conn, proposed)?;
    let proposed = &effective;
    let mut members = group.map(|g| g.direct.clone()).unwrap_or_default();
    let mut items = Vec::new();
    let mut total = 0;
    let mut remaining_dropped = GROUP_SUBSCRIPTION_FILTER_PREVIEW_TOTAL_SAMPLE_LIMIT;
    let mut remaining = GROUP_SUBSCRIPTION_FILTER_PREVIEW_TOTAL_SAMPLE_LIMIT;
    let mut statement = conn
        .prepare("SELECT id,name,protocol FROM nodes WHERE subscription_id=?1 ORDER BY id")
        .map_err(sqlite_io_error)?;
    // Reuse the last compiled filter for a bulk operation, without an unbounded cache.
    let mut previous = None;
    for (index, (sid, rule)) in proposed.iter().enumerate() {
        if !conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM subscriptions WHERE id=?1)",
                [sid],
                |r| r.get::<_, bool>(0),
            )
            .map_err(sqlite_io_error)?
        {
            return Err(invalid(format!("unknown subscription {sid}")));
        }
        if previous.as_ref().map(|(prior, _)| *prior) != Some(rule) {
            previous = Some((
                rule,
                rule.compile()
                    .map_err(|e| invalid(format!("subscription {sid}: {e}")))?,
            ));
        }
        let Some((_, filter)) = &previous else {
            return Err(io::Error::other("filter unavailable"));
        };
        let limit = remaining
            .div_ceil(proposed.len() - index)
            .min(GROUP_SUBSCRIPTION_FILTER_PREVIEW_PER_SUBSCRIPTION_SAMPLE_LIMIT);
        let mut samples = Vec::new();
        let mut dropped = Vec::new();
        let mut protocols = std::collections::BTreeSet::new();
        let mut matched = 0;
        let mut scanned = 0;
        let mut excluded = 0;
        let mut rows = statement.query([sid]).map_err(sqlite_io_error)?;
        while let Some(row) = rows.next().map_err(sqlite_io_error)? {
            scanned += 1;
            let name = decode_product_label(&row.get::<_, String>(1).map_err(sqlite_io_error)?);
            let protocol = row.get::<_, String>(2).map_err(sqlite_io_error)?;
            if sample {
                protocols.insert(protocol.to_ascii_lowercase());
            }
            let decision = shared.decide(&name, &protocol, filter);
            let nid: i64 = row.get(0).map_err(sqlite_io_error)?;
            match decision {
                Decision::Miss => continue,
                Decision::Excluded => {
                    excluded += 1;
                    if sample && remaining_dropped > 0 && dropped.len() < limit.min(3) {
                        remaining_dropped -= 1;
                        dropped.push(json!({"id":nid,"name":name,"protocol":protocol}))
                    }
                }
                Decision::Keep => {
                    members.insert(nid);
                    matched += 1;
                    if sample && samples.len() < limit {
                        samples.push(json!({"id":nid,"name":name,"protocol":protocol}));
                    }
                }
            }
        }
        total += matched;
        remaining -= samples.len();
        items.push(json!({"subscriptionId":sid,"protocols":protocols,"totalCount":scanned,"excludedCount":excluded,"matchedCount":matched,
            "sampleTruncated":matched>samples.len(),"sampleMatchedNodes":samples,"sampleExcludedNodes":dropped}));
    }
    let count = members.len();
    let issue = group.and_then(|g| g.issue(count));
    let warning=group.filter(|g|g.required && count==0).map(|g|json!({"code":"empty_referenced_group","group":g.name,"message":format!("group {} has no matched nodes; applying this configuration will fail",g.name)}));
    Ok(
        json!({"filterVersion":if *pool==Pool::default(){2}else{3},"poolVersion":1,"matchedCount":total,"items":items,"finalCount":count,"validationError":issue,"warning":warning,
        "groupVersion":group.map(|g|g.version),"inputVersion":current_runtime_external_input_version(conn)?}),
    )
}

pub(crate) fn initialize_group_bindings(
    conn: &Connection,
    gid: i64,
    body: &Value,
) -> io::Result<bool> {
    if ["excludeRegex", "filter", "excludeNameRegex"]
        .iter()
        .any(|k| body.get(k).is_some())
    {
        return Err(invalid(
            "unsupported filter alias, use nameFilter or nameFilterRegex",
        ));
    }
    let mut fields = json!({});
    for key in [
        "subscriptionScope",
        "excludedSubscriptionIds",
        "nodeFilter",
        "subscriptionIds",
        "nameFilterRegex",
        "nameFilter",
        "filterVersion",
        "bindings",
    ] {
        if let Some(value) = body.get(key) {
            fields[key] = value.clone();
        }
    }
    if fields == json!({}) || fields == json!({"subscriptionIds":[]}) {
        return Ok(false);
    }
    if fields.get("subscriptionScope").is_some()
        && fields.get("bindings").is_none()
        && fields.get("subscriptionIds").is_none()
    {
        fields["bindings"] = json!([]);
    }
    let pool = Pool::parse(&fields)?;
    let rules = parse(&fields, false, fields.get("bindings").is_some())?;
    let group = Group::read(conn, gid)?;
    let result = evaluate(conn, &rules, Some(&group), false, &pool)?;
    if let Some(reason) = result["validationError"].as_str() {
        return Err(invalid(reason));
    }
    for (sid, rule) in &rules {
        if !pool.all() || rule != &NameFilter::default() {
            rule.store(conn, gid, *sid)?
        }
    }
    pool.store(conn, gid)?;
    Ok(!rules.is_empty() || pool != Pool::default())
}

pub fn group_subscription_filter_preview_value(
    state: &Path,
    ids: &[i64],
    pattern: Option<&str>,
) -> io::Result<Value> {
    preview(
        state,
        &json!({"subscriptionIds":ids,"nameFilterRegex":pattern}),
    )
}
fn preview(state: &Path, body: &Value) -> io::Result<Value> {
    let replace = body.get("bindings").is_some();
    let mut proposed = parse(body, true, replace)?;
    let mut conn = open_state_connection(state)?;
    let tx = conn.transaction().map_err(sqlite_io_error)?;
    let group = body
        .get("groupId")
        .map(|v| Group::read(&tx, id(v)?))
        .transpose()?;
    if let Some(g) = &group {
        if body
            .get("expectedVersion")
            .is_some_and(|v| v.as_i64() != Some(g.version))
        {
            return Err(conflict());
        }
    }
    let mut pool = if replace && body["filterVersion"] == 3 {
        Pool::parse(body)?
    } else {
        group.as_ref().map(|g| g.pool.clone()).unwrap_or_default()
    };
    if let Some(g) = &group
        && !replace
    {
        for (sid, rule) in &mut proposed {
            if pool.excluded_subscription_ids.remove(sid)
                && body.get("nameFilter").is_none()
                && body.get("nameFilterRegex").is_none()
            {
                *rule = g.rules.get(sid).cloned().unwrap_or_default();
            }
        }
        for (sid, rule) in &g.rules {
            proposed.entry(*sid).or_insert_with(|| rule.clone());
        }
    }
    let mut result = evaluate(&tx, &proposed, group.as_ref(), true, &pool)?;
    if body["filterVersion"] == 3 {
        result["filterVersion"] = json!(3);
    }
    Ok(result)
}
pub fn preview_group_subscription_filter(state: &Path, request: &HttpRequest) -> HttpResponse {
    respond(
        json_body(request)
            .map_err(invalid)
            .and_then(|body| preview(state, &body)),
    )
}
pub fn replace_group_subscriptions(state: &Path, request: &HttpRequest, gid: i64) -> HttpResponse {
    modify_bindings(state, request, gid, None)
}
pub(crate) fn modify_bindings(
    state: &Path,
    request: &HttpRequest,
    gid: i64,
    add: Option<bool>,
) -> HttpResponse {
    respond(
        json_body(request)
            .map_err(invalid)
            .and_then(|body| modify(state, gid, add, &body)),
    )
}
fn modify(state: &Path, gid: i64, add: Option<bool>, body: &Value) -> io::Result<Value> {
    let changes = parse(body, false, add.is_none())?;
    if add == Some(false) && changes.values().any(|rule| rule != &NameFilter::default()) {
        return Err(invalid("DELETE accepts subscription IDs only"));
    }
    let mut conn = open_state_connection(state)?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(sqlite_io_error)?;
    let group = Group::read(&tx, gid)?;
    if add.is_none() && body["expectedVersion"].as_i64().is_none() {
        return Err(invalid("expectedVersion required"));
    }
    if body
        .get("expectedVersion")
        .is_some_and(|v| v.as_i64() != Some(group.version))
    {
        return Err(conflict());
    }
    if let Some(input) = body.get("expectedInputVersion")
        && input.as_i64() != Some(current_runtime_external_input_version(&tx)?)
    {
        return Err(conflict());
    }
    // Incremental operations only edit the listed sources. Never reset
    // an existing pool or silently discard a shared filter.
    let mut pool = if add.is_some() {
        group.pool.clone()
    } else {
        Pool::parse(body)?
    };
    if group.pool != Pool::default() && body["filterVersion"] != 3 {
        return Err(invalid("use filterVersion 3 to edit a node pool"));
    }
    let mut proposed = if add.is_some() {
        group.rules.clone()
    } else {
        Bindings::new()
    };
    for (sid, rule) in changes {
        if add == Some(false) {
            if pool.all() {
                pool.excluded_subscription_ids.insert(sid);
            } else {
                proposed.remove(&sid);
            }
        } else {
            if body.get("filterVersion").is_none()
                && group.rules.get(&sid).is_some_and(NameFilter::extended)
            {
                return Err(invalid("use filterVersion 2 to edit this subscription"));
            }
            if add == Some(true)
                && pool.all()
                && pool.excluded_subscription_ids.remove(&sid)
                && body.get("nameFilter").is_none()
                && body.get("nameFilterRegex").is_none()
            {
                continue;
            }
            proposed.insert(sid, rule);
        }
    }
    let preview = evaluate(&tx, &proposed, Some(&group), false, &pool)?;
    // Even empty overrides must reference an existing source. Drop them only
    // after validation so saving the same proposal cannot disagree with preview.
    if pool.all() {
        proposed.retain(|_, rule| rule != &NameFilter::default());
    }
    if let Some(reason) = preview["validationError"].as_str() {
        return Err(invalid(reason));
    }
    if !preview["warning"].is_null() && body["confirmEmpty"] != true {
        return Ok(
            json!({"confirmationRequired":true,"warning":preview["warning"],"error":preview["warning"]["message"]}),
        );
    }
    if proposed != group.rules || pool != group.pool {
        pool.store(&tx, gid)?;
        for sid in group.rules.keys().filter(|id| !proposed.contains_key(id)) {
            tx.execute(
                "DELETE FROM group_subscriptions WHERE group_id=?1 AND subscription_id=?2",
                [gid, *sid],
            )
            .map_err(sqlite_io_error)?;
        }
        for (sid, rule) in &proposed {
            if group.rules.get(sid) != Some(rule) {
                rule.store(&tx, gid, *sid)?;
            }
        }
        if tx
            .execute(
                "UPDATE groups SET version=version+1 WHERE id=?1 AND version=?2",
                [gid, group.version],
            )
            .map_err(sqlite_io_error)?
            != 1
        {
            return Err(conflict());
        }
    }
    let mut result = get_group_value_with_conn(&tx, gid)?.ok_or_else(conflict)?;
    if !preview["warning"].is_null() {
        result["warning"] = preview["warning"].clone();
    }
    tx.commit().map_err(sqlite_io_error)?;
    Ok(result)
}

#[cfg(test)]
#[path = "../tests/unit/group_filter_preview.rs"]
mod tests;
