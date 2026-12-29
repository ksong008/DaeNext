use std::io;
use std::path::Path;

use control_api::{
    ImportBundleOutcome, export_bundle as export_product_bundle,
    import_bundle as import_product_bundle,
};
use serde_json::Value;

use super::{UserRecord, operation_log};

pub(super) fn export_bundle(state: &Path, user: &UserRecord) -> io::Result<Value> {
    export_product_bundle(state, user)
}

pub(super) fn import_bundle(
    state: &Path,
    config_dir: &Path,
    body: &Value,
    user: &UserRecord,
) -> io::Result<ImportBundleOutcome> {
    let outcome = import_product_bundle(state, body, user).inspect_err(|_| {
        let _ = operation_log(
            config_dir,
            state,
            "bundle_import",
            "error",
            "Bundle import failed",
            Default::default(),
        );
    })?;
    let _ = operation_log(
        config_dir,
        state,
        "bundle_import",
        "info",
        "DAE bundle imported by Rust daed",
        Default::default(),
    );
    Ok(outcome)
}
