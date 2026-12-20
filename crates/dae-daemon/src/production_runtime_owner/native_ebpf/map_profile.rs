use super::*;
use dae_resident_dataplane::facade::selected_resident_runtime_profile_name;

const MAP_PROFILE_ENV: &str = "RESIDENT_EBPF_MAP_PROFILE";
const MAP_PROFILE_LEGACY_ENV: &str = "DAE_EBPF_MAP_PROFILE";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct NativeMapProfileSelection {
    pub(super) profile: RuntimeMapProfile,
    pub(super) source: &'static str,
    pub(super) invalid_value: Option<String>,
}

pub(super) fn selected_native_map_profile() -> NativeMapProfileSelection {
    let runtime_profile =
        RuntimeMapProfile::parse(selected_resident_runtime_profile_name()).unwrap_or_default();
    select_native_map_profile(
        std::env::var(MAP_PROFILE_ENV).ok().as_deref(),
        std::env::var(MAP_PROFILE_LEGACY_ENV).ok().as_deref(),
        runtime_profile,
    )
}

fn select_native_map_profile(
    configured: Option<&str>,
    legacy_configured: Option<&str>,
    runtime_profile: RuntimeMapProfile,
) -> NativeMapProfileSelection {
    if let Some(value) = configured {
        return parsed_selection(value, "env", runtime_profile);
    }
    if let Some(value) = legacy_configured {
        return parsed_selection(value, "compatibility-env", runtime_profile);
    }
    NativeMapProfileSelection {
        profile: runtime_profile,
        source: "runtime-profile",
        invalid_value: None,
    }
}

fn parsed_selection(
    value: &str,
    source: &'static str,
    runtime_profile: RuntimeMapProfile,
) -> NativeMapProfileSelection {
    match RuntimeMapProfile::parse(value) {
        Some(profile) => NativeMapProfileSelection {
            profile,
            source,
            invalid_value: None,
        },
        None => NativeMapProfileSelection {
            profile: runtime_profile,
            source: "invalid-env-runtime-profile",
            invalid_value: Some(value.to_owned()),
        },
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/production_runtime_owner/native_ebpf/map_profile/tests.rs"]
mod tests;
