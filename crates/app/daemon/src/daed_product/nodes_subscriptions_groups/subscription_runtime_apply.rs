use super::{
    BTreeMap, Instant, Path, ProductRuntimeLifecycleLogMode, ProductRuntimeManager,
    SubscriptionRuntimeApplyResult, operation_log, restore_runtime_from_state,
};

pub(super) fn apply_runtime_after_subscription_change(
    state: &Path,
    config_dir: &Path,
    runtime: &ProductRuntimeManager,
    runtime_input_changed: bool,
    source: &str,
) -> SubscriptionRuntimeApplyResult {
    if !runtime_input_changed || !runtime.is_running() {
        return SubscriptionRuntimeApplyResult::default();
    }
    let reload_started_at = Instant::now();
    match restore_runtime_from_state(
        runtime,
        state,
        Some(config_dir),
        ProductRuntimeLifecycleLogMode::ReloadSubscriptionRefresh,
    ) {
        Ok(report) if report["coalesced"] == true => {
            let _ = operation_log(
                config_dir,
                state,
                "reload_result",
                "info",
                "[Reload] Coalesced",
                BTreeMap::from([
                    ("source".into(), source.into()),
                    ("coalesced".into(), "true".into()),
                    ("applied".into(), "false".into()),
                ]),
            );
            SubscriptionRuntimeApplyResult::default()
        }
        Ok(report) => {
            let applied = report["applied"].as_bool().unwrap_or(true);
            let mut fields = BTreeMap::new();
            fields.insert("source".to_owned(), source.to_owned());
            fields.insert("applied".to_owned(), applied.to_string());
            fields.insert(
                "elapsed".to_owned(),
                format!("{:?}", reload_started_at.elapsed()),
            );
            let _ = operation_log(
                config_dir,
                state,
                "reload_result",
                "info",
                "[Reload] Finished",
                fields,
            );
            SubscriptionRuntimeApplyResult {
                requested: true,
                applied,
                report: Some(report),
                error: None,
            }
        }
        Err(error) => {
            let mut fields = BTreeMap::new();
            fields.insert("source".to_owned(), source.to_owned());
            fields.insert("error".to_owned(), error.clone());
            let _ = operation_log(
                config_dir,
                state,
                "reload_result",
                "error",
                "[Reload] Failed to reload",
                fields,
            );
            SubscriptionRuntimeApplyResult {
                requested: true,
                error: Some(format!(
                    "failed to reload runtime after subscription change: {error}"
                )),
                ..SubscriptionRuntimeApplyResult::default()
            }
        }
    }
}
