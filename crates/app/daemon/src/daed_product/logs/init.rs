#[cfg(test)]
use super::clear_log_file_preserving_startup_reload_logs;
use super::{
    Arc, HashMap, Mutex, OnceLock, Path, PathBuf, ProductLogPolicy, ProductRuntimeManager,
    ResidentEventLogDecision, ResidentEventMetadata, Value, dispatch_resident_event_product_log,
    ensure_log_dir, ensure_state_schema, io, log_level_enabled, open_state_connection,
    product_log_runtime_for, prune_log_file, resident_event_product_log_level,
    resident_event_product_log_level_from_metadata, set_resident_event_log_policies,
};
pub(crate) static LOG_LAST_ID_CACHE: OnceLock<Mutex<Option<(PathBuf, u64)>>> = OnceLock::new();
pub(crate) static LOG_VISIBLE_FIRST_ID_CACHE: OnceLock<Mutex<HashMap<PathBuf, u64>>> =
    OnceLock::new();

pub(crate) fn initialize_log_store(config_dir: &Path, state: &Path) -> io::Result<()> {
    ensure_state_schema(state)?;
    ensure_log_dir(config_dir)?;
    super::boot_epoch(config_dir, state)?;
    let conn = open_state_connection(state)?;
    prune_log_file(config_dir, &conn)
}

pub(crate) fn register_resident_event_product_log_sink(config_dir: &Path, state: &Path) {
    let _ = refresh_resident_event_log_policy(config_dir, state);
    let config_dir = config_dir.to_path_buf();
    let state = state.to_path_buf();
    dataplane::facade::set_checked_event_log_sink(move |event, critical| {
        dispatch_resident_event_product_log(&config_dir, &state, event, critical)
    });
}

pub(crate) fn refresh_resident_event_log_policy(config_dir: &Path, state: &Path) -> io::Result<()> {
    let policy = ProductLogPolicy::load(state)?;
    if let Some(runtime) = product_log_runtime_for(config_dir) {
        runtime.replace_policy(policy.clone())?;
    }
    let ProductLogPolicy {
        runtime_level,
        max_entries,
        max_bytes,
    } = policy;
    let value_runtime_level = runtime_level.clone();
    let value_policy = Arc::new(move |event: &Value| {
        let event_name = event.get("event").and_then(Value::as_str).unwrap_or("");
        let level = if event_name.is_empty() {
            "debug"
        } else {
            resident_event_product_log_level(event_name, event)
        };
        let persist = log_level_enabled(level, &value_runtime_level);
        ResidentEventLogDecision {
            persist,
            level: persist.then(|| level.to_owned()),
            max_entries: max_entries as usize,
            max_bytes: max_bytes as u64,
        }
    });
    let prefilter_policy = Arc::new(move |metadata: ResidentEventMetadata| {
        let level = resident_event_product_log_level_from_metadata(metadata);
        let persist = log_level_enabled(level, &runtime_level);
        ResidentEventLogDecision {
            persist,
            level: (persist || metadata.lossless()).then(|| level.to_owned()),
            max_entries: max_entries as usize,
            max_bytes: max_bytes as u64,
        }
    });
    set_resident_event_log_policies(Some(value_policy), Some(prefilter_policy));
    Ok(())
}

pub(crate) static LOG_POLICY_CHANGE: Mutex<()> = Mutex::new(());

pub(crate) fn change_log_level(config_dir: &Path, state: &Path, level: &str) -> io::Result<()> {
    let _change = LOG_POLICY_CHANGE
        .lock()
        .map_err(|_| io::Error::other("log policy unavailable"))?;
    let old = super::current_runtime_log_level(state)?;
    if old == level {
        return Ok(());
    }
    super::set_metadata(state, "runtime_log_level", level)?;
    if let Err(e) = refresh_resident_event_log_policy(config_dir, state) {
        super::set_metadata(state, "runtime_log_level", &old)
            .and_then(|()| refresh_resident_event_log_policy(config_dir, state))
            .map_err(|rollback| {
                io::Error::other(format!(
                    "log policy failed: {e}, recovery failed: {rollback}"
                ))
            })?;
        return Err(e);
    }
    Ok(())
}

pub(crate) fn refresh_log_policy_and_apply_log_limits(
    config_dir: &Path,
    state: &Path,
    runtime: Option<&ProductRuntimeManager>,
) -> io::Result<()> {
    refresh_resident_event_log_policy(config_dir, state)?;
    apply_log_limits_without_runtime(config_dir, state)?;
    if let Some(runtime) = runtime {
        runtime.prune_resident_event_log()?;
    }
    Ok(())
}

fn apply_log_limits_without_runtime(config_dir: &Path, state: &Path) -> io::Result<()> {
    if product_log_runtime_for(config_dir).is_some() {
        return Ok(());
    }
    ensure_state_schema(state)?;
    let conn = open_state_connection(state)?;
    prune_log_file(config_dir, &conn)
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/logs/init.rs"]
mod test_helpers;
#[cfg(test)]
pub(crate) use test_helpers::*;
