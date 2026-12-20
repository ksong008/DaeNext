use super::*;

pub(super) fn validate_prepared_dataplane(
    prepared: &ResidentPreparedDataplane,
) -> Result<(), String> {
    if !resident_dataplane_enabled() {
        return Err(format!(
            "resident production runtime requires {DEFAULT_RESIDENT_DATAPLANE_ENV}=1; userspace dataplane is explicitly disabled"
        ));
    }
    prepared.require_enabled()
}

pub(super) fn validate_started_dataplane(
    report: &Value,
    runtime_present: bool,
    listeners_published: bool,
) -> Result<(), String> {
    if report["status"].as_str() != Some("pass")
        || report["enabled"].as_bool() != Some(true)
        || !runtime_present
        || !listeners_published
    {
        return Err(format!(
            "resident dataplane is not ready: status={}, enabled={}, runtime_present={runtime_present}, listeners_published={listeners_published}",
            report["status"], report["enabled"]
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../../tests/unit/production_runtime_owner/resident/dataplane_admission/tests.rs"]
mod tests;
