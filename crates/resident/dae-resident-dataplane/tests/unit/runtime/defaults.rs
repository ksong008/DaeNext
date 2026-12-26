use super::*;

#[test]
fn resident_manual_probe_auto_default_stays_in_safe_range() {
    let value = resident_manual_latency_probe_concurrency_default();
    assert!(value >= RESIDENT_MANUAL_LATENCY_PROBE_CONCURRENCY_DEFAULT_MIN);
    assert!(value <= RESIDENT_MANUAL_LATENCY_PROBE_CONCURRENCY_DEFAULT_MAX);
}

#[test]
fn manual_and_background_tcp_probe_budgets_are_independent() {
    let sections = dae_config::parser::parse_config(
        "global {}\nnode {}\ngroup {}\nrouting { fallback: direct }\ndns {}",
    )
    .unwrap();
    let mut config = dae_config::schema::build_config(&sections).unwrap();
    assert_eq!(
        resident_tcp_latency_probe_timeout_from_config(&config),
        Duration::from_millis(RESIDENT_TCP_LATENCY_PROBE_TIMEOUT_MS_DEFAULT as u64)
    );
    assert_eq!(
        resident_tcp_health_probe_timeout(),
        Duration::from_millis(RESIDENT_TCP_HEALTH_PROBE_TIMEOUT_MS_DEFAULT as u64)
    );
    config.global.resident_tcp_probe_timeout_ms = Some(8_000);
    assert_eq!(
        resident_tcp_latency_probe_timeout_from_config(&config),
        Duration::from_secs(8)
    );
    assert_eq!(
        resident_tcp_health_probe_timeout(),
        Duration::from_millis(RESIDENT_TCP_HEALTH_PROBE_TIMEOUT_MS_DEFAULT as u64)
    );
}
