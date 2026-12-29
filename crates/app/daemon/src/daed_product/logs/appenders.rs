use super::{
    BTreeMap, Instant, Path, Value, allocator_profile, append_product_log_without_runtime,
    ensure_state_schema, io, normalize_log_level_name, operation_log, product_log_runtime_for,
};
pub(crate) fn append_log_for_config(
    config_dir: &Path,
    state: &Path,
    level: &str,
    message: &str,
) -> io::Result<()> {
    append_log_fields_for_config(config_dir, state, level, message, BTreeMap::new())
}

#[cfg(test)]
pub(crate) fn append_lifecycle_log_for_config(
    config_dir: &Path,
    state: &Path,
    level: &str,
    message: &str,
) -> io::Result<()> {
    append_lifecycle_log_fields_for_config(config_dir, state, level, message, BTreeMap::new())
}

pub(crate) fn append_log_fields_for_config(
    config_dir: &Path,
    state: &Path,
    level: &str,
    message: &str,
    fields: BTreeMap<String, String>,
) -> io::Result<()> {
    append_log_fields_for_config_with_policy(config_dir, state, level, message, fields, true)
}

pub(crate) fn append_log_fields_for_config_detached(
    config_dir: &Path,
    state: &Path,
    level: &str,
    message: &str,
    fields: BTreeMap<String, String>,
) -> io::Result<()> {
    let Some(level) = normalize_log_level_name(level) else {
        return Ok(());
    };
    if let Some(runtime) = product_log_runtime_for(config_dir) {
        return runtime.append_detached(level, message, fields, true);
    }
    append_log_fields_for_config_with_policy(config_dir, state, &level, message, fields, true)
}

#[cfg(test)]
pub(crate) fn append_lifecycle_log_fields_for_config(
    config_dir: &Path,
    state: &Path,
    level: &str,
    message: &str,
    fields: BTreeMap<String, String>,
) -> io::Result<()> {
    let code = if message.starts_with("[Reload]") {
        "reload_result"
    } else {
        "startup_result"
    };
    operation_log(config_dir, state, code, level, message, fields)
}

pub(crate) fn append_startup_step_completed_for_config(
    config_dir: &Path,
    state: &Path,
    step: &str,
    started_at: Instant,
    mut fields: BTreeMap<String, String>,
) -> io::Result<()> {
    fields.insert("step".to_owned(), step.to_owned());
    fields.insert("elapsed".to_owned(), format!("{:?}", started_at.elapsed()));
    operation_log(
        config_dir,
        state,
        "startup_step",
        "debug",
        "[Startup] step completed",
        fields,
    )
}

pub(crate) fn append_startup_runtime_evidence_logs_for_config(
    config_dir: &Path,
    state: &Path,
    report: &Value,
) -> io::Result<()> {
    let evidence = report
        .get("residentStartupEvidence")
        .or_else(|| report.get("startupEvidence"))
        .unwrap_or(&Value::Null);
    let bpf_loader = evidence.get("bpfLoader").filter(|value| !value.is_null());
    let mut summary = BTreeMap::new();
    if let Some(loader) = bpf_loader {
        operation_log(
            config_dir,
            state,
            "bpf_memory_hint",
            "debug",
            "BPF loading may temporarily require 120MB of free memory",
            BTreeMap::new(),
        )?;
        insert_json_log_field(&mut summary, "object_source", loader.get("objectSource"));
        insert_json_log_field(
            &mut summary,
            "kernel_ebpf_program_rewrite",
            loader.get("kernelEbpfProgramRewrite"),
        );
    }
    if let Some(loaded) = evidence.get("loadedEbpf") {
        insert_json_log_field(&mut summary, "program_count", loaded.get("programCount"));
        insert_json_log_field(&mut summary, "map_count", loaded.get("mapCount"));
    }
    if !summary.is_empty() {
        if let Some(bindings) = evidence.get("bindings").and_then(Value::as_array) {
            summary.insert("binding_count".into(), bindings.len().to_string());
        }
        operation_log(
            config_dir,
            state,
            "bpf_loaded",
            "info",
            "Loaded eBPF programs and maps",
            summary,
        )?;
    }

    if let Some(bindings) = evidence.get("bindings").and_then(Value::as_array) {
        for binding in bindings {
            let Some(program) = binding.get("programName").and_then(Value::as_str) else {
                continue;
            };
            let Some(interface) = binding.get("interface").and_then(Value::as_str) else {
                continue;
            };
            let backend = binding.get("backend").and_then(Value::as_str);
            let mut fields = BTreeMap::new();
            insert_json_log_field(&mut fields, "role", binding.get("role"));
            insert_json_log_field(&mut fields, "direction", binding.get("direction"));
            insert_json_log_field(&mut fields, "priority", binding.get("priority"));
            insert_json_log_field(&mut fields, "handle", binding.get("handle"));
            let message = if let Some(backend) = backend {
                format!("Bind {program} via Rust/Aya {backend} on {interface}")
            } else {
                format!("Bind {program} via Rust/Aya on {interface}")
            };
            operation_log(config_dir, state, "bpf_binding", "debug", &message, fields)?;
        }
    }

    if let Some(routing_sets) = evidence.get("routingMatchSets").and_then(Value::as_array) {
        for routing in routing_sets {
            let Some(len) = json_scalar_to_string(routing.get("len")) else {
                continue;
            };
            let Some(max_entries) = json_scalar_to_string(routing.get("maxEntries")) else {
                continue;
            };
            let mut fields = BTreeMap::new();
            insert_json_log_field(&mut fields, "interface", routing.get("interface"));
            insert_json_log_field(&mut fields, "map", routing.get("mapName"));
            insert_json_log_field(&mut fields, "map_id", routing.get("mapId"));
            operation_log(
                config_dir,
                state,
                "routing_set_loaded",
                "debug",
                &format!("Routing match set len: {len}/{max_entries}"),
                fields,
            )?;
        }
    }

    Ok(())
}

pub(crate) fn insert_json_log_field(
    fields: &mut BTreeMap<String, String>,
    key: &str,
    value: Option<&Value>,
) {
    if let Some(value) = json_scalar_to_string(value) {
        fields.insert(key.to_owned(), value);
    }
}

pub(crate) fn json_scalar_to_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(value) if !value.is_empty() => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        _ => None,
    }
}

pub(crate) fn append_log_fields_for_config_with_policy(
    config_dir: &Path,
    state: &Path,
    level: &str,
    message: &str,
    fields: BTreeMap<String, String>,
    respect_runtime_log_level: bool,
) -> io::Result<()> {
    let Some(level) = normalize_log_level_name(level) else {
        return Ok(());
    };
    if let Some(runtime) = product_log_runtime_for(config_dir) {
        return runtime.append(level, message, fields, respect_runtime_log_level);
    }
    ensure_state_schema(state)?;
    append_product_log_without_runtime(
        config_dir,
        state,
        level,
        message,
        fields,
        respect_runtime_log_level,
    )
}

pub(crate) fn append_startup_reclaim_decision_log_for_config(
    config_dir: &Path,
    state: &Path,
    _report: &Value,
    force: bool,
) -> io::Result<()> {
    let mut fields = BTreeMap::new();
    fields.insert("force".to_owned(), force.to_string());
    fields.insert(
        "allocator_profile".to_owned(),
        allocator_profile().to_owned(),
    );
    operation_log(
        config_dir,
        state,
        "allocator_reclaim",
        "debug",
        "[Startup] post-startup gc requested",
        fields,
    )
}
