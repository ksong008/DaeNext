use super::{
    AppState, Arc, HttpRequest, HttpResponse, LatencyJobCancelError, Value,
    add_node_latency_job_value, cancel_node_latency_job_value, enqueue_node_latency_job, json,
    json_body, list_stored_node_latencies_value,
};

pub(in crate::daed_product) fn api_get_node_latencies(app: &AppState) -> HttpResponse {
    let result = list_stored_node_latencies_value(&app.state);
    match result {
        Ok(mut value) => {
            add_node_latency_job_value(&mut value, &app.latency_jobs);
            HttpResponse::json(200, value)
        }
        Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
    }
}

fn exact_id(value: &str) -> Option<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|&id| id > 0 && id <= i64::MAX as u64 && id.to_string() == value)
}
pub(in crate::daed_product) fn api_get_node_latency_job(
    app: &AppState,
    request: &HttpRequest,
    caller: i64,
) -> HttpResponse {
    let (key, id) = match request.query.iter().next() {
        None => (None, None),
        Some((field, values))
            if request.query.len() == 1 && values.len() == 1 && !values[0].is_empty() =>
        {
            match field.as_str() {
                "client_request_id" => (Some(values[0].as_str()), None),
                "job_id" if exact_id(&values[0]).is_some() => (None, exact_id(&values[0])),
                _ => return HttpResponse::json(400, json!({"error":"invalid job lookup"})),
            }
        }
        _ => return HttpResponse::json(400, json!({"error":"invalid job lookup"})),
    };
    match app.latency_jobs.lookup(&app.state, caller, key, id) {
        Ok(job) if job.is_null() && !request.query.is_empty() => {
            HttpResponse::json(404, json!({"error":"job_not_found"}))
        }
        Ok(job) => HttpResponse::json(200, json!({"job":job})),
        Err(err) => HttpResponse::json(500, json!({"error":err.to_string()})),
    }
}
pub(in crate::daed_product) fn api_refresh_group_health(
    app: &AppState,
    request: &HttpRequest,
) -> HttpResponse {
    let Ok(body) = json_body(request) else {
        return HttpResponse::json(400, json!({"error":"invalid group"}));
    };
    let Some(id) = body["group_id"]
        .as_i64()
        .filter(|id| *id > 0 && body.as_object().is_some_and(|obj| obj.len() == 1))
    else {
        return HttpResponse::json(400, json!({"error":"group_id required"}));
    };
    let name = match super::open_state_connection(&app.state)
        .and_then(|conn| control_api::subscription::latency_group_name(&conn, id))
    {
        Ok(v) => v,
        Err(e) => {
            return HttpResponse::json(
                if e.kind() == std::io::ErrorKind::InvalidInput {
                    400
                } else {
                    500
                },
                json!({"error":e.to_string()}),
            );
        }
    };
    match app.runtime.refresh_group_health(&name) {
        Ok(generation) => HttpResponse::json(
            202,
            json!({"status":"queued","generation":generation,"group_id":id}),
        ),
        Err(code) => HttpResponse::json(503, json!({"error":code,"retryable":true})),
    }
}

pub(in crate::daed_product) fn api_cancel_node_latency_job(
    app: &AppState,
    request: &HttpRequest,
) -> HttpResponse {
    let body = match json_body(request) {
        Ok(body) => body,
        Err(err) => return HttpResponse::json(400, json!({"error": err.to_string()})),
    };
    let Some(job_id) = body
        .get("job_id")
        .and_then(Value::as_str)
        .and_then(exact_id)
        .filter(|_| body.as_object().is_some_and(|v| v.len() == 1))
    else {
        return HttpResponse::json(400, json!({"error": "latency job id is required"}));
    };
    match cancel_node_latency_job_value(&app.latency_jobs, job_id) {
        Ok(value) => HttpResponse::json(200, value),
        Err(LatencyJobCancelError::NoCurrentJob) => HttpResponse::json(
            404,
            json!({"error": LatencyJobCancelError::NoCurrentJob.to_string()}),
        ),
        Err(err @ LatencyJobCancelError::JobIdMismatch { .. }) => {
            HttpResponse::json(409, json!({"error": err.to_string()}))
        }
        Err(err @ LatencyJobCancelError::ManagerUnavailable) => {
            HttpResponse::json(500, json!({"error": err.to_string()}))
        }
    }
}

pub(in crate::daed_product) fn api_test_node_latencies(
    app: &AppState,
    request: &HttpRequest,
    caller: i64,
) -> HttpResponse {
    let parsed = match control_api::subscription::LatencyRequest::parse(&request.body) {
        Ok(v) => v,
        Err(err) => return HttpResponse::json(400, json!({"error":err.to_string()})),
    };
    match enqueue_node_latency_job(
        &app.state,
        &app.config_dir,
        Arc::clone(&app.control_runtime),
        Arc::clone(&app.runtime),
        Arc::clone(&app.latency_jobs),
        caller,
        parsed,
    ) {
        Ok(value) => HttpResponse::json(
            if value.get("code").is_some() {
                409
            } else {
                200
            },
            value,
        ),
        Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
            HttpResponse::json(400, json!({"error":err.to_string()}))
        }
        Err(err) => HttpResponse::json(500, json!({"error": err.to_string()})),
    }
}
