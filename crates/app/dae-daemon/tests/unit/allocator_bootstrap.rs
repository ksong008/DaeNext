use super::*;

#[test]
fn allocator_bootstrap_is_reserved_for_the_long_running_server() {
    assert!(allocator_bootstrap_required_for_command(Some(OsStr::new(
        "run"
    ))));
    for command in [
        None,
        Some(OsStr::new("version")),
        Some(OsStr::new("reload")),
        Some(OsStr::new("latency-probe-helper")),
        Some(OsStr::new("bpf-loader")),
    ] {
        assert!(!allocator_bootstrap_required_for_command(command));
    }
}

#[test]
fn automatic_arena_count_tracks_effective_parallelism_with_a_small_cap() {
    assert_eq!(jemalloc_automatic_arena_count(0), 1);
    assert_eq!(jemalloc_automatic_arena_count(1), 1);
    assert_eq!(jemalloc_automatic_arena_count(2), 2);
    assert_eq!(jemalloc_automatic_arena_count(64), 2);
}

#[test]
fn adaptive_configuration_keeps_the_validated_background_policy() {
    let single_cpu = jemalloc_adaptive_configuration(1);
    assert!(single_cpu.contains("narenas:1"));
    assert!(single_cpu.contains("max_background_threads:1"));
    assert!(single_cpu.contains("dirty_decay_ms:5000"));
    assert!(single_cpu.contains("muzzy_decay_ms:5000"));
    assert!(single_cpu.contains("percpu_arena:disabled"));

    let multi_cpu = jemalloc_adaptive_configuration(4);
    assert_eq!(multi_cpu, JEMALLOC_BUILD_FALLBACK);
    assert!(multi_cpu.contains("narenas:2"));
    assert!(!multi_cpu.contains("percpu_arena:percpu"));
}

#[test]
fn shorter_decay_is_an_explicit_operator_choice() {
    let decision =
        jemalloc_bootstrap_decision(Some("dirty_decay_ms:1000,muzzy_decay_ms:0".into()), 4);
    assert_eq!(
        decision.source,
        JemallocConfigurationSource::EffectiveEnvironment
    );
    assert_eq!(decision.restart_configuration, None);
}

#[test]
fn effective_prefixed_configuration_has_precedence() {
    let decision = jemalloc_bootstrap_decision(Some("narenas:7".into()), 1);
    assert_eq!(
        decision.source,
        JemallocConfigurationSource::EffectiveEnvironment
    );
    assert_eq!(decision.restart_configuration, None);
}

#[test]
fn empty_effective_configuration_does_not_disable_the_default() {
    let decision = jemalloc_bootstrap_decision(Some(OsString::new()), 1);
    assert_eq!(
        decision.source,
        JemallocConfigurationSource::AdaptiveDefault
    );
    assert_eq!(
        decision.restart_configuration,
        Some(OsString::from(jemalloc_adaptive_configuration(1)))
    );
}

#[test]
fn invalid_effective_configuration_is_replaced_by_the_adaptive_default() {
    for invalid in [
        "not-a-malloc-conf",
        "narenas:0",
        "background_thread:maybe",
        "dirty_decay_ms:-2",
        "percpu_arena:unknown",
    ] {
        let decision = jemalloc_bootstrap_decision(Some(invalid.into()), 4);
        assert_eq!(
            decision.source,
            JemallocConfigurationSource::AdaptiveDefault,
            "{invalid}"
        );
        assert_eq!(
            decision.restart_configuration,
            Some(OsString::from(jemalloc_adaptive_configuration(4))),
            "{invalid}"
        );
    }
}

#[test]
fn absent_override_selects_the_affinity_aware_default() {
    let single_cpu = jemalloc_bootstrap_decision(None, 1);
    assert_eq!(
        single_cpu.source,
        JemallocConfigurationSource::AdaptiveDefault
    );
    assert_eq!(
        single_cpu.restart_configuration,
        Some(OsString::from(jemalloc_adaptive_configuration(1)))
    );

    let multi_cpu = jemalloc_bootstrap_decision(None, 8);
    assert_eq!(
        multi_cpu.source,
        JemallocConfigurationSource::AdaptiveDefault
    );
    assert_eq!(
        multi_cpu.restart_configuration,
        Some(OsString::from(jemalloc_adaptive_configuration(8)))
    );
}

#[test]
fn glibc_preserves_explicit_arena_limits_independently_of_jemalloc() {
    assert!(!glibc_arena_override(None, None));
    for value in ["0", "1", "8", ""] {
        assert!(glibc_arena_override(Some(OsStr::new(value)), None));
    }
    for value in [
        "glibc.malloc.arena_max=0",
        "glibc.malloc.trim_threshold=0:glibc.malloc.arena_max=8:glibc.malloc.tcache_count=4",
    ] {
        assert!(glibc_arena_override(None, Some(OsStr::new(value))));
    }
    for value in [
        "glibc.malloc.arena_test=4",
        "other=glibc.malloc.arena_max=6",
    ] {
        assert!(!glibc_arena_override(None, Some(OsStr::new(value))));
    }
}
