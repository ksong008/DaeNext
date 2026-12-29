use super::{
    AllocatorReclaimBusyKind, AppState, DEFAULT_LOG_QUERY_LIMIT, HttpRequest, HttpResponse, Value,
    allocator_reclaim_busy, io, json, json_body, log_settings_value, normalize_log_level_filter,
    refresh_log_policy_and_apply_log_limits, update_log_limits,
};

const LARGE_CONTROL_LOG_QUERY_LIMIT: usize = 1_000;

pub(in crate::daed_product) fn api_logs(app: &AppState, request: &HttpRequest) -> HttpResponse {
    let level = match log_level_filter_from_request(request) {
        Ok(level) => level,
        Err(err) => return HttpResponse::json(400, json!({"error": err})),
    };
    let query = super::log_query_text(request);
    let limit = request
        .query
        .get("limit")
        .and_then(|values| values.first())
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|limit| *limit > 0)
        .unwrap_or(DEFAULT_LOG_QUERY_LIMIT);
    let _reclaim_busy = (limit >= LARGE_CONTROL_LOG_QUERY_LIMIT)
        .then(|| allocator_reclaim_busy(AllocatorReclaimBusyKind::LargeControl));
    match super::list_log_range(
        &app.config_dir,
        &app.state,
        level.as_deref(),
        query.as_deref(),
        limit,
        super::LogRange::new(request),
    ) {
        Ok(value) => HttpResponse::json(200, value),
        Err(err) => log_query_error_response(err),
    }
}

pub(in crate::daed_product) fn log_query_error_response(err: io::Error) -> HttpResponse {
    if err.kind() != io::ErrorKind::WouldBlock {
        return HttpResponse::json(500, json!({"error": err.to_string()}));
    }
    let mut response = HttpResponse::json(
        503,
        json!({
            "error": err.to_string(),
            "errorCode": "log_snapshot_unstable",
            "retryable": true,
        }),
    );
    response
        .extra_headers
        .push(("Retry-After".to_owned(), "1".to_owned()));
    response
}

pub(in crate::daed_product) fn log_level_filter_from_request(
    request: &HttpRequest,
) -> Result<Option<String>, String> {
    super::validate_log_query(request)?;
    let level = request
        .query
        .get("level")
        .and_then(|values| values.first())
        .map(String::as_str);
    normalize_log_level_filter(level).map_err(|err| err.to_string())
}

pub(in crate::daed_product) fn api_clear_logs(app: &AppState) -> HttpResponse {
    match super::clear_product_history(app) {
        Ok(()) => HttpResponse::json(200, json!({"cleared": true})),
        Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
    }
}

pub(in crate::daed_product) fn api_get_log_settings(app: &AppState) -> HttpResponse {
    match log_settings_value(&app.state) {
        Ok(value) => HttpResponse::json(200, value),
        Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
    }
}

pub(in crate::daed_product) fn api_set_log_settings(
    app: &AppState,
    request: &HttpRequest,
) -> HttpResponse {
    let body = match json_body(request) {
        Ok(body) => body,
        Err(err) => return HttpResponse::json(400, json!({"error": err})),
    };
    let Ok(_change) = super::LOG_POLICY_CHANGE.lock() else {
        return HttpResponse::json(500, json!({"error":"log policy unavailable"}));
    };
    match update_log_limits(
        &app.state,
        body.get("maxEntries").and_then(Value::as_i64),
        body.get("maxBytes").and_then(Value::as_i64),
    )
    .and_then(|()| {
        refresh_log_policy_and_apply_log_limits(&app.config_dir, &app.state, Some(&app.runtime))?;
        Ok(())
    }) {
        Ok(()) => match log_settings_value(&app.state) {
            Ok(value) => HttpResponse::json(200, value),
            Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
        },
        Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
    }
}
