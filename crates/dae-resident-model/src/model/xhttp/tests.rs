use super::*;

#[test]
fn official_xmux_normalization_preserves_runtime_generation() {
    let xmux = ResidentXhttpXmuxPlan {
        runtime_generation: 42,
        physical_connection_limit: 0,
        max_concurrency: None,
        max_connections: None,
        c_max_reuse_times: None,
        h_max_request_times: None,
        h_max_reusable_secs: None,
        h_keep_alive_period: 0,
    };
    let normalized = xmux.official_normalized();
    assert_eq!(normalized.runtime_generation, 42);
    assert!(normalized.physical_connection_limit > 0);
    assert_eq!(normalized.max_concurrency, Some((0, 0)));
    assert_eq!(normalized.max_connections, Some((3, 3)));
}

#[test]
fn official_packet_up_defaults_preserve_xray_scheduler_bounds() {
    let settings = ResidentXhttpSettingsPlan::official_default();
    assert_eq!(
        settings.normalized_sc_max_each_post_bytes(),
        (1_000_000, 1_000_000)
    );
    assert!(
        ResidentXhttpSettingsPlan::client_max_post_bytes()
            >= settings.normalized_sc_max_each_post_bytes().1 as usize
    );
    assert_eq!(settings.normalized_sc_min_posts_interval_ms(), (30, 30));
    assert_eq!(settings.normalized_sc_max_buffered_posts(), 30);
}
