use super::Path;

pub(super) use control_api::runtime::RuntimeActivationIdentity;

pub(super) fn persist_recovered_runtime_identity(
    state: &Path,
    identity: &RuntimeActivationIdentity,
) -> Result<(), String> {
    control_api::runtime::persist_recovered_runtime_identity(state, identity)
}

#[cfg(test)]
#[path = "../../../tests/unit/daed_product/runtime_manager/activation_identity.rs"]
mod tests;
