use super::*;

#[test]
fn post_burst_waits_for_the_full_quiet_window() {
    let state_lock =
        ALLOCATOR_IDLE_RECLAIM_STATE.get_or_init(|| Mutex::new(default_idle_reclaim_state()));
    let mut state = state_lock.lock().unwrap();
    *state = default_idle_reclaim_state();
    state.allocated_high_water = 64 * 1024 * 1024;
    drop(state);
    let started_at = Instant::now();

    let (post_burst, first) =
        idle_reclaim_post_burst_quiet_window(started_at, 48 * 1024 * 1024, Duration::from_secs(30));
    let (_, ready) = idle_reclaim_post_burst_quiet_window(
        started_at + Duration::from_secs(30),
        48 * 1024 * 1024,
        Duration::from_secs(30),
    );

    assert!(post_burst);
    assert!(!first.ready);
    assert_eq!(first.elapsed, Duration::ZERO);
    assert!(ready.ready);
    assert_eq!(ready.elapsed, Duration::from_secs(30));
}

#[test]
fn a_short_busy_lease_completion_starts_the_quiet_window() {
    let state_lock =
        ALLOCATOR_IDLE_RECLAIM_STATE.get_or_init(|| Mutex::new(default_idle_reclaim_state()));
    let mut state = state_lock.lock().unwrap();
    *state = default_idle_reclaim_state();
    state.previous_busy_completion_count = 10;
    drop(state);
    let started_at = Instant::now();

    let first = idle_reclaim_busy_quiet_window(started_at, 0, 11, Duration::from_secs(10));
    let ready = idle_reclaim_busy_quiet_window(
        started_at + Duration::from_secs(10),
        0,
        11,
        Duration::from_secs(10),
    );

    assert!(!first.ready);
    assert!(ready.ready);
}
