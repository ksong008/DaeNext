use super::*;

pub(super) fn valid_dimensions(rows: &[Value]) -> bool {
    let mut seen = HashSet::new();
    !rows.is_empty()
        && rows.iter().all(|row| {
            let key = (row["family"].as_str(), row["probeType"].as_str());
            let dim = row["networkDimension"].as_str();
            matches!(
                (key, dim),
                ((Some("ipv4"), Some("tcp")), Some("tcp4"))
                    | ((Some("ipv6"), Some("tcp")), Some("tcp6"))
            ) && seen.insert(key)
                && match row["alive"].as_bool() {
                    Some(true) => row["latencyMs"].as_i64().is_some_and(|v| v >= 0),
                    Some(false) => row["latencyMs"].is_null(),
                    None => false,
                }
        })
}

pub(super) fn save_dimensions(
    conn: &Connection,
    result: &NodeLatencyWrite,
) -> io::Result<Vec<Value>> {
    if result.target.is_empty() || !valid_dimensions(&result.families) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid probe dimensions",
        ));
    }

    if let Some(id) = result.job_id {
        let n = conn
            .execute(
                "UPDATE latency_job_members SET success=?
             WHERE job_id=? AND node_id=? AND identity=? AND success IS NULL
             AND EXISTS(SELECT 1 FROM latency_jobs WHERE id=? AND ended IS NULL)",
                params![
                    result.alive,
                    id as i64,
                    result.node_id,
                    runtime_execution_identity(&result.node_link),
                    id as i64
                ],
            )
            .map_err(latency_sqlite_io_error)?;
        if n != 1 {
            return Err(io::Error::other("duplicate or stale diagnostic result"));
        }
    }
    conn.execute(
        "DELETE FROM node_latency_dimensions WHERE node_id=? AND target<>?",
        params![result.node_id, result.target],
    )
    .map_err(latency_sqlite_io_error)?;
    let mut dims = Vec::new();
    for row in &result.families {
        let error_kind = if row["alive"] == true {
            None
        } else {
            Some(match row["error_kind"].as_str() {
                Some(
                    v @ ("timeout" | "dns_error" | "connect_error" | "tls_error" | "http_error"
                    | "unsupported_family"),
                ) => v,
                _ if row["healthState"] == "unavailable" => "unsupported_family",
                _ => "unknown",
            })
        };
        let status = match error_kind {
            None => "ok",
            Some("timeout") => "timeout",
            Some("unsupported_family") => "not_applicable",
            _ => "failed",
        };
        // Keep family-specific diagnostics across polling without persisting raw transport errors.
        let diagnostic = row["diagnostic"].as_object().map(|d| json!({
            "reason":d.get("reason").and_then(Value::as_str).filter(|r|r.len()<=32 && r.bytes().all(|c|c.is_ascii_lowercase() || c==b'_')),
            "host":d.get("host").and_then(Value::as_str).filter(|h|h.len()<=255 && h.bytes().all(|c|c.is_ascii_alphanumeric() || b".:-[]_".contains(&c))),
            "elapsedMs":d.get("elapsedMs").and_then(Value::as_u64),
            "httpStatus":d.get("httpStatus").and_then(Value::as_u64).filter(|n|(100..600).contains(n)),
        }));
        let (ms,at)=conn.query_row("INSERT INTO node_latency_dimensions(node_id,target,family,probe_type,latency_ms,alive,tested_at,last_success_ms,last_success_at,status,error_kind,diagnostic)
 VALUES(?1,?2,?3,?4,?5,?6,?7,?5,CASE WHEN ?6 THEN ?7 END,?8,?9,?10)
 ON CONFLICT(node_id,target,family,probe_type) DO UPDATE SET latency_ms=?5,alive=?6,tested_at=?7,status=?8,error_kind=?9,diagnostic=?10,
 last_success_ms=coalesce(?5,last_success_ms),last_success_at=coalesce(excluded.last_success_at,last_success_at)
 RETURNING last_success_ms,last_success_at",
 params![result.node_id,result.target,row["family"].as_str(),row["probeType"].as_str(),row["latencyMs"].as_i64(),row["alive"].as_bool(),result.tested_at,status,error_kind,diagnostic.as_ref().map(Value::to_string)],
 |r| Ok((r.get::<_,Option<i64>>(0)?,r.get::<_,Option<String>>(1)?))).map_err(latency_sqlite_io_error)?;
        dims.push(json!({"diagnostic":diagnostic,"error_kind":error_kind,"targetIdentity":result.target,"family":row["family"],"probeType":row["probeType"],"status":status,
 "latencyMs":row["latencyMs"],"alive":row["alive"],"testedAt":result.tested_at,"lastSuccessMs":ms,"lastSuccessAt":at}));
    }
    Ok(dims)
}
pub(super) fn load_dimensions(conn: &Connection) -> io::Result<HashMap<i64, Vec<Value>>> {
    let mut stmt=conn.prepare("SELECT node_id,target,family,probe_type,latency_ms,alive,tested_at,last_success_ms,last_success_at,coalesce(status,CASE WHEN alive THEN 'ok' ELSE 'failed' END),error_kind,diagnostic FROM node_latency_dimensions ORDER BY node_id,family").map_err(latency_sqlite_io_error)?;
    let mut rows = stmt.query([]).map_err(latency_sqlite_io_error)?;
    let mut data = HashMap::<i64, Vec<Value>>::new();
    while let Some(row) = rows.next().map_err(latency_sqlite_io_error)? {
        let read = || -> rusqlite::Result<(i64, Value)> {
            Ok((
                row.get(0)?,
                json!({
                    "diagnostic":row.get::<_,Option<String>>(11)?.and_then(|d|serde_json::from_str::<Value>(&d).ok()),
                    "error_kind":row.get::<_,Option<String>>(10)?,"status":row.get::<_,String>(9)?,"targetIdentity":row.get::<_,String>(1)?,"family":row.get::<_,String>(2)?,"probeType":row.get::<_,String>(3)?,
                    "latencyMs":row.get::<_,Option<i64>>(4)?,"alive":row.get::<_,bool>(5)?,"testedAt":row.get::<_,String>(6)?,
                    "lastSuccessMs":row.get::<_,Option<i64>>(7)?,"lastSuccessAt":row.get::<_,Option<String>>(8)?
                }),
            ))
        };
        let (id, value) = read().map_err(latency_sqlite_io_error)?;
        data.entry(id).or_default().push(value);
    }
    Ok(data)
}
