use super::*;

#[test]
fn map_profile_selection_prefers_primary_and_reports_invalid_values() {
    let selected = select_native_map_profile(
        Some("low_memory"),
        Some("high"),
        RuntimeMapProfile::Balanced,
    );
    assert_eq!(selected.profile, RuntimeMapProfile::LowMemory);
    assert_eq!(selected.source, "env");
    assert!(selected.invalid_value.is_none());

    let invalid = select_native_map_profile(Some("unknown"), None, RuntimeMapProfile::LowMemory);
    assert_eq!(invalid.profile, RuntimeMapProfile::LowMemory);
    assert_eq!(invalid.source, "invalid-env-runtime-profile");
    assert_eq!(invalid.invalid_value.as_deref(), Some("unknown"));
}

#[test]
fn map_profile_selection_uses_legacy_only_when_primary_is_absent() {
    let selected =
        select_native_map_profile(None, Some("high-performance"), RuntimeMapProfile::LowMemory);
    assert_eq!(selected.profile, RuntimeMapProfile::HighPerformance);
    assert_eq!(selected.source, "compatibility-env");

    let automatic = select_native_map_profile(None, None, RuntimeMapProfile::HighPerformance);
    assert_eq!(automatic.profile, RuntimeMapProfile::HighPerformance);
    assert_eq!(automatic.source, "runtime-profile");
}
