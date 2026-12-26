use super::*;

pub(crate) fn validate_product_config_path(path: &Path, runtime: bool) -> Result<Value, String> {
    validate_product_config_path_with_state(path, runtime, None)
}
