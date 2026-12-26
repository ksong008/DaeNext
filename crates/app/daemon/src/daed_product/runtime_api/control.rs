use super::*;
mod failure;
use failure::reload_error;

#[derive(Clone)]
pub(in crate::daed_product) struct RuntimeReloadHttpContext {
    config_dir: PathBuf,
    state: PathBuf,
    runtime: Arc<ProductRuntimeManager>,
}

impl RuntimeReloadHttpContext {
    pub(in crate::daed_product) fn from_app(app: &AppState) -> Self {
        Self {
            config_dir: app.config_dir.clone(),
            state: app.state.clone(),
            runtime: Arc::clone(&app.runtime),
        }
    }
}

pub(in crate::daed_product) fn api_runtime_reload(
    app: &AppState,
    request: &HttpRequest,
) -> HttpResponse {
    api_runtime_reload_with_context(&RuntimeReloadHttpContext::from_app(app), request, || {
        app.shutdown.is_requested()
    })
}

pub(in crate::daed_product) fn api_runtime_reload_with_context(
    context: &RuntimeReloadHttpContext,
    request: &HttpRequest,
    cancelled: impl Fn() -> bool,
) -> HttpResponse {
    let reload_started_at = Instant::now();
    let before = context.runtime.policy_snapshot().map(|s| s.0);
    let failed = |error: &CoordinatedRuntimeReloadError| {
        reload_error(
            error,
            before,
            context.runtime.policy_snapshot(),
            context.runtime.reconciliation_required(),
        )
    };
    let invalid = |message: &str| {
        failed(&CoordinatedRuntimeReloadError::Prepare(
            RuntimeReloadPrepareError::BuildConfig(message.into()),
        ))
    };
    let body = match json_body(request) {
        Ok(body) if body.is_object() => body,
        Ok(_) => return invalid("reload body must be an object"),
        Err(error) => return invalid(&error.to_string()),
    };
    let dry = match body.get("dry") {
        Some(Value::Bool(dry)) => *dry,
        None => false,
        _ => return invalid("dry must be a boolean"),
    };
    if dry {
        let (plan, diagnostics) =
            match prepare_runtime_reload_preview(&context.state, &context.runtime) {
                Ok(plan) => plan,
                Err(err) => {
                    let mut fields = BTreeMap::new();
                    fields.insert("source".to_owned(), "api".to_owned());
                    fields.insert("dry".to_owned(), dry.to_string());
                    fields.insert("error".to_owned(), err.to_string());
                    let _ = append_lifecycle_log_fields_for_config(
                        &context.config_dir,
                        &context.state,
                        "error",
                        err.api_log_message(),
                        fields,
                    );
                    return failed(&CoordinatedRuntimeReloadError::Prepare(err));
                }
            };
        let preview = if body.get("diagnosticsOnly").and_then(Value::as_bool) == Some(true) {
            Value::Null
        } else {
            plan.report(Some(&context.config_dir), true)
        };
        let mut fields = BTreeMap::new();
        fields.insert("source".to_owned(), "api".to_owned());
        fields.insert("dry".to_owned(), "true".to_owned());
        fields.insert("applied".to_owned(), "false".to_owned());
        fields.insert(
            "elapsed".to_owned(),
            format!("{:?}", reload_started_at.elapsed()),
        );
        let _ = append_lifecycle_log_fields_for_config(
            &context.config_dir,
            &context.state,
            "info",
            "[Reload] Preview finished",
            fields,
        );
        let mut response = match preview {
            Value::Object(report) => report,
            _ => Map::new(),
        };
        response.insert("applied".to_owned(), json!(0));
        response.insert("dry".to_owned(), json!(true));
        response.insert("reloadPreview".to_owned(), diagnostics);
        response.insert("runtimeStarted".to_owned(), json!(false));
        return HttpResponse::json(200, Value::Object(response));
    }
    let applied = match coordinate_runtime_reload_until(
        &context.runtime,
        &context.state,
        Some(&context.config_dir),
        RuntimeApplyIntent::ApiReload,
        || {
            std::borrow::Cow::Owned(
                stored_successful_node_latency_seed_snapshots(&context.state).unwrap_or_default(),
            )
        },
        AllocatorReclaimReason::ReloadCompleted,
        cancelled,
    ) {
        Ok(applied) => applied,
        Err(err) => {
            let mut fields = BTreeMap::new();
            fields.insert("source".to_owned(), "api".to_owned());
            fields.insert("dry".to_owned(), "false".to_owned());
            fields.insert("error".to_owned(), err.to_string());
            let _ = append_lifecycle_log_fields_for_config(
                &context.config_dir,
                &context.state,
                "error",
                err.api_log_message(),
                fields,
            );
            return failed(&err);
        }
    };
    let mut fields = BTreeMap::new();
    fields.insert("source".to_owned(), "api".to_owned());
    fields.insert("dry".to_owned(), "false".to_owned());
    fields.insert("applied".to_owned(), applied.applied.to_string());
    fields.insert("coalesced".to_owned(), applied.coalesced.to_string());
    fields.insert(
        "elapsed".to_owned(),
        format!("{:?}", reload_started_at.elapsed()),
    );
    let _ = append_lifecycle_log_fields_for_config(
        &context.config_dir,
        &context.state,
        "info",
        "[Reload] Finished",
        fields,
    );
    let mut response = match applied.materialized_report {
        Value::Object(report) => report,
        _ => Map::new(),
    };
    response.insert(
        "applied".to_owned(),
        json!(if applied.applied { 1 } else { 0 }),
    );
    response.insert("dry".to_owned(), json!(false));
    response.insert(
        "reloadDecision".to_owned(),
        applied.runtime_report["reloadDecision"].clone(),
    );
    response.insert("coalesced".to_owned(), json!(applied.coalesced));
    response.insert(
        "runtimeStarted".to_owned(),
        json!(context.runtime.is_running()),
    );
    response.insert(
        "pendingProcessTransition".to_owned(),
        json!(applied.pending_process_transition),
    );
    response.insert("allocatorReclaim".to_owned(), applied.allocator_reclaim);
    HttpResponse::json(200, Value::Object(response))
}

pub(in crate::daed_product) fn api_runtime_stop(app: &AppState) -> HttpResponse {
    match stop_runtime_and_persist(&app.state, &app.runtime) {
        Ok(mut report) => {
            let mut fields = BTreeMap::new();
            fields.insert(
                "was_running".to_owned(),
                report["wasRunning"].as_bool().unwrap_or(false).to_string(),
            );
            if let Some(elapsed_ms) = report["stopElapsedMs"].as_u64() {
                fields.insert("stop_elapsed_ms".to_owned(), elapsed_ms.to_string());
            }
            let _ = append_lifecycle_log_fields_for_config(
                &app.config_dir,
                &app.state,
                "info",
                "[Stop] runtime stopped by Rust daed",
                fields,
            );
            if let Value::Object(map) = &mut report {
                map.insert("runtime".to_owned(), app.runtime.summary());
            }
            HttpResponse::json(200, report)
        }
        Err(err) => HttpResponse::json(500, json!({"error": err})),
    }
}

pub(in crate::daed_product) fn api_get_runtime_log_level(app: &AppState) -> HttpResponse {
    let level = get_metadata(&app.state, "runtime_log_level")
        .unwrap_or_else(|_| Some(DEFAULT_RUNTIME_LOG_LEVEL.to_owned()))
        .unwrap_or_else(|| DEFAULT_RUNTIME_LOG_LEVEL.to_owned());
    let level =
        normalize_runtime_log_level(&level).unwrap_or_else(|| DEFAULT_RUNTIME_LOG_LEVEL.to_owned());
    HttpResponse::json(200, json!({"level": level}))
}

pub(in crate::daed_product) fn api_set_runtime_log_level(
    app: &AppState,
    request: &HttpRequest,
) -> HttpResponse {
    let body = match json_body(request) {
        Ok(body) => body,
        Err(err) => return HttpResponse::json(400, json!({"error": err})),
    };
    let Some(level) = normalize_runtime_log_level(
        body.get("level")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_RUNTIME_LOG_LEVEL),
    ) else {
        return HttpResponse::json(400, json!({"error": "invalid log level"}));
    };
    if let Err(err) = set_metadata(&app.state, "runtime_log_level", &level) {
        return HttpResponse::json(500, json!({"error": err.to_string()}));
    }
    if let Err(err) =
        refresh_log_policy_and_reset_logs(&app.config_dir, &app.state, Some(&app.runtime))
    {
        return HttpResponse::json(500, json!({"error": err.to_string()}));
    }
    HttpResponse::json(200, json!({"level": level}))
}

pub(in crate::daed_product) fn normalize_runtime_log_level(level: &str) -> Option<String> {
    normalize_log_level_name(level)
}
