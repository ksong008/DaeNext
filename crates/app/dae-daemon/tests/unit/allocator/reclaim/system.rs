use super::*;

#[test]
fn system_allocator_reclaim_defaults_to_enabled_and_respects_opt_out() {
    assert!(system_allocator_trim_enabled_from(None));
    for value in ["1", "true", "on", "YES"] {
        assert!(system_allocator_trim_enabled_from(Some(value)));
    }
    for value in ["0", "false", "off", "NO"] {
        assert!(!system_allocator_trim_enabled_from(Some(value)));
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn system_allocator_reclaim_executes_glibc_trim() {
    let (status, detail) = system_allocator_trim();
    assert_eq!(status, "pass");
    assert_eq!(detail["operation"], "malloc_trim");
}
