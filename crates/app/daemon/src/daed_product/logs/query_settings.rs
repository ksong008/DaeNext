use super::{
    DEFAULT_LOG_QUERY_LIMIT, Instant, MAX_LOG_LINE_BYTES, MAX_LOG_MAX_BYTES, MAX_LOG_MAX_ENTRIES,
    MAX_LOG_QUERY_LIMIT, MIN_LOG_MAX_BYTES, MIN_LOG_MAX_ENTRIES, Path, ProductLogContentVersion,
    Value, VecDeque, ensure_state_schema, io, json, log_entry_matches_filter, log_entry_value,
    log_settings_tuple, normalize_log_level_filter, open_state_connection, parse_log_entry_line,
    with_product_log_snapshot,
};
// Log timestamps are written at second precision with an explicit UTC offset.
pub(super) fn log_seconds(ts: &str) -> Option<u64> {
    let n = |a, b| ts.get(a..b)?.parse::<i64>().ok();
    let (mut y, m, d, h, min, sec) = (
        n(0, 4)?,
        n(5, 7)?,
        n(8, 10)?,
        n(11, 13)?,
        n(14, 16)?,
        n(17, 19)?,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || min > 59 || sec > 60 {
        return None;
    }
    let off = match ts.get(19..20)? {
        "Z" => 0,
        "+" | "-" => {
            (n(20, 22)? * 3600 + n(23, 25)? * 60) * if ts.as_bytes()[19] == b'-' { -1 } else { 1 }
        }
        _ => return None,
    };
    // March-based Gregorian years, relative to 1970-01-01.
    y -= i64::from(m <= 2);
    let days = 365 * y + y / 4 - y / 100
        + y / 400
        + (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5
        + d
        - 719469;
    u64::try_from(days * 86400 + h * 3600 + min * 60 + sec - off).ok()
}
#[derive(Default, Clone, Copy)]
pub(crate) struct LogRange {
    generation: Option<u64>,
    before: Option<u64>,
    end_id: Option<u64>,
    earliest: Option<u64>,
    from: Option<u64>,
    to: Option<u64>,
}
impl LogRange {
    pub(crate) fn new(request: &super::HttpRequest) -> Self {
        let get = |key| param(request, key).and_then(|v| v.parse().ok());
        Self {
            generation: get("generation"),
            before: get("before_id"),
            end_id: get("snapshot_id"),
            earliest: get("earliest_id"),
            from: get("from"),
            to: get("to"),
        }
    }
    pub(crate) fn contains(&self, entry: &super::ProductLogEntry) -> bool {
        if self.before.is_some_and(|id| entry.id >= id)
            || self.end_id.is_some_and(|id| entry.id > id)
        {
            return false;
        }
        (self.from.is_none() && self.to.is_none())
            || log_seconds(&entry.ts).is_some_and(|ts| {
                self.from.is_none_or(|from| ts >= from) && self.to.is_none_or(|to| ts <= to)
            })
    }
}
#[cfg(test)]
pub(crate) fn list_logs_value(
    config_dir: &Path,
    state: &Path,
    level: Option<&str>,
    query: Option<&str>,
    limit: usize,
) -> io::Result<Value> {
    list_log_range(config_dir, state, level, query, limit, LogRange::default())
}
pub(crate) fn list_log_range(
    config_dir: &Path,
    state: &Path,
    level: Option<&str>,
    query: Option<&str>,
    limit: usize,
    range: LogRange,
) -> io::Result<Value> {
    let _inventory = super::prepare_inventory(config_dir, state)?;
    let limit = if limit == 0 {
        DEFAULT_LOG_QUERY_LIMIT
    } else {
        limit.min(MAX_LOG_QUERY_LIMIT)
    };
    let level = normalize_log_level_filter(level)?;
    let query = query
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_lowercase);
    with_product_log_snapshot(config_dir, |snapshot| {
        let b = &snapshot.bounds;
        let gap = range.generation.is_some_and(|g| g != b.generation)
            || range.earliest.is_some_and(|i| i < b.earliest)
            || range.end_id.is_some_and(|i| i > b.latest);
        let mut budget = 32;
        let mut next_before = None;
        let scan_started = Instant::now();
        let mut items = VecDeque::new();
        let mut line = Vec::new();
        'files: for file in snapshot.files.rev() {
            if gap {
                break;
            }
            let sealed = file.sealed_version();
            if let Some((first, last)) = file.ids() {
                if range.before.is_some_and(|id| first >= id)
                    || range.end_id.is_some_and(|id| first > id)
                {
                    continue;
                }
                if range.from.is_some() || range.to.is_some() {
                    if let Some(v) = sealed
                        && let Some((_, lo, hi)) = super::log_cache_lock(&snapshot.store.time_index)
                            .iter()
                            .find(|(ver, _, _)| *ver == v)
                            .copied()
                        && (range.from.is_some_and(|f| hi < f) || range.to.is_some_and(|t| lo > t))
                    {
                        continue;
                    }
                    if budget == 0 {
                        next_before = Some(last.saturating_add(1));
                        break;
                    }
                    budget -= 1;
                }
            }
            let mut input = Some(file.open()?);
            if let Some(entries) = super::parsed_cache::sealed_entries(
                &snapshot.store,
                &mut input,
                sealed,
                scan_started,
            )? {
                for entry in entries.iter() {
                    if entry.id >= snapshot.first_visible_id
                        && range.contains(entry)
                        && log_entry_matches_filter(entry, level.as_deref(), query.as_deref())
                    {
                        items.push_front(log_entry_value(entry.clone()));
                        if items.len() == limit {
                            break 'files;
                        }
                    }
                }
                continue;
            }
            let mut reader = super::reverse_reader::ReverseFileLineReader::new(
                input.take().expect("opened snapshot file"),
                MAX_LOG_LINE_BYTES * 2,
            );
            while reader.read_line(&mut line)? {
                let Ok(text) = std::str::from_utf8(&line) else {
                    continue;
                };
                let Some(entry) = parse_log_entry_line(text) else {
                    continue;
                };
                if entry.id < snapshot.first_visible_id
                    || !range.contains(&entry)
                    || !log_entry_matches_filter(&entry, level.as_deref(), query.as_deref())
                {
                    continue;
                }
                items.push_front(log_entry_value(entry));
                if items.len() == limit {
                    break;
                }
            }
            if let Some(version) = sealed
                && ProductLogContentVersion::from_metadata(&reader.metadata()?) != version
            {
                return Err(super::store::snapshot_changed());
            }
            if items.len() == limit {
                break;
            }
        }
        if items.len() == limit {
            next_before = items
                .front()
                .and_then(|v| v["id"].as_u64())
                .filter(|id| *id > b.earliest);
        }
        let b = snapshot.bounds;
        Ok(
            json!({"gap":gap,"nextBeforeId":next_before,"generation":b.generation.to_string(),"earliestId":b.earliest,"latestId":b.latest,"visibleCount":b.count,"droppedCount":super::log_losses(),"lastExitSummary":b.summary,"items": items.into_iter().collect::<Vec<_>>()}),
        )
    })
}

pub(crate) fn log_settings_value(state: &Path) -> io::Result<Value> {
    ensure_state_schema(state)?;
    let conn = open_state_connection(state)?;
    let (max_entries, max_bytes) = log_settings_tuple(&conn)?;
    drop(conn);
    Ok(json!({
        "maxEntries": max_entries,
        "maxBytes": max_bytes,
        "minMaxEntries": MIN_LOG_MAX_ENTRIES,
        "maxMaxEntries": MAX_LOG_MAX_ENTRIES,
        "minMaxBytes": MIN_LOG_MAX_BYTES,
        "maxMaxBytes": MAX_LOG_MAX_BYTES,
    }))
}

fn param<'a>(request: &'a super::HttpRequest, k: &str) -> Option<&'a str> {
    request.query.get(k)?.first().map(String::as_str)
}
pub(crate) fn validate_log_query(request: &super::HttpRequest) -> Result<(), String> {
    let q = param(request, "q").unwrap_or("");
    if q.len() > 256
        || q.split_whitespace().count() > 8
        || q.split_whitespace().any(|s| s.starts_with('='))
    {
        return Err("invalid log query".into());
    }
    if !matches!(
        param(request, "category").unwrap_or("all"),
        "all" | "system" | "config" | "subscription" | "health" | "tcp" | "udp" | "dns"
    ) {
        return Err("invalid log category".into());
    }
    for k in [
        "generation",
        "before_id",
        "snapshot_id",
        "earliest_id",
        "from",
        "to",
    ] {
        if param(request, k).is_some_and(|v| v.parse::<u64>().is_err()) {
            return Err(format!("invalid {k}"));
        }
    }
    let range = LogRange::new(request);
    if matches!((range.from,range.to),(Some(f),Some(t)) if f>t) {
        return Err("invalid time range".into());
    }
    Ok(())
}
pub(crate) fn log_query_text(request: &super::HttpRequest) -> Option<String> {
    let mut q = param(request, "q").unwrap_or("").to_lowercase();
    if let Some(category) = param(request, "category").filter(|c| *c != "all") {
        q.push_str(" category=");
        q.push_str(category);
    }
    (!q.is_empty()).then_some(q)
}
