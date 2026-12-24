use super::*;

#[test]
fn learning_is_per_upstream_with_a_warmup_and_clamps() {
    let local = Health::default();
    let far = Health::default();
    for i in 0..8 {
        assert_eq!(local.gap().as_millis(), 300);
        local.success(local.begin().unwrap(), Duration::from_millis(20));
        far.success(
            far.begin().unwrap(),
            Duration::from_millis(if i == 0 { 900 } else { 400 }),
        );
    }
    assert_eq!(local.gap().as_millis(), 150);
    assert_eq!(far.gap(), MAX);
    far.success(far.begin().unwrap(), Duration::from_millis(100));
    far.success(far.begin().unwrap(), Duration::from_millis(100));
    assert_eq!(far.gap().as_millis(), 480);
}

#[test]
fn hard_cooldown_is_single_probe_and_soft_cancellation_is_separate() {
    let h = Health::default();
    for _ in 0..3 {
        h.failed(h.begin().unwrap());
    }
    assert_eq!(h.rank(), 2);
    assert!((29_900..=30_000).contains(&(h.until.load(Relaxed) / 2 - now_ms())));
    h.until.store(2, Release);
    let probe = h.begin().unwrap();
    assert_eq!(probe.gap, MAX);
    assert!((0..100).all(|_| h.begin().is_none()));
    h.failed(probe);
    assert!((59_900..=60_000).contains(&(h.until.load(Relaxed) / 2 - now_ms())));
    h.until.store(2, Release);
    h.success(h.begin().unwrap(), Duration::from_millis(400));
    assert_eq!(h.rank(), 0);
    for _ in 0..6 {
        h.slow_cancel(h.begin().unwrap(), Duration::from_millis(320));
    }
    assert_eq!(h.rank(), 1);
    assert_eq!(h.hard.load(Relaxed), 0);
    h.until.store(2, Release);
    assert_eq!(h.begin().unwrap().gap, MAX);
}
