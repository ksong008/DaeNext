use super::*;

#[test]
fn quiet_period_is_sampled_once_until_either_direction_progresses() {
    let mut idle = IdleSamples::default();
    let stats = |up, down| DirectTcpRelayStats {
        client_to_direct: up,
        direct_to_client: down,
    };
    assert!(!idle.observe(stats(0, 0)));
    assert!(idle.observe(stats(0, 0)));
    for _ in 0..300 {
        assert!(!idle.observe(stats(0, 0)));
    }
    assert!(!idle.observe(stats(100, 0)));
    assert!(!idle.observe(stats(100, 0)));
    assert!(!idle.observe(stats(100, 1)));
    assert!(!idle.observe(stats(100, 1)));
    assert!(idle.observe(stats(100, 1)));
}
