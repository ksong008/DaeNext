use super::*;

#[test]
fn first_deadline_falls_back_only_for_unsupported_absolute_time() {
    let ttl = 60 * REFRESH_NS;
    for (arrival, interval, first, expected) in [
        (100, ttl, 0, vec![(ttl + 100, 1)]),
        (100, ttl, -22, vec![(ttl + 100, 1), (ttl, 0)]),
        (0, ttl, 0, vec![(ttl, 0)]),
        (100, 200, 0, vec![(200, 0)]),
    ] {
        let mut calls = vec![];
        assert!(
            start_at_arrival(arrival, interval, |t, f| {
                calls.push((t, f));
                if calls.len() == 1 { first } else { 0 }
            })
            .is_ok()
        );
        assert_eq!(calls, expected);
    }
    let mut n = 0;
    assert!(matches!(
        start_at_arrival(100, ttl, |_, _| {
            n += 1;
            -12
        }),
        Err(ArmError::Start)
    ));
    assert_eq!(n, 1);
    assert!(matches!(
        start_at_arrival(100, ttl, |_, _| -22),
        Err(ArmError::Start)
    ));
}

#[test]
fn recent_window_only_skips_live_refreshes_and_preserves_idle_time() {
    let idle = 60 * REFRESH_NS;
    let last = 10 * REFRESH_NS;
    assert!(!recent(PENDING, 1, idle));
    assert!(!recent(RETIRING, 1, idle));
    assert!(!recent(last, last - 1, idle));
    assert!(recent(last, last, idle));
    assert!(recent(last, last + REFRESH_NS - 1, idle));
    assert!(!recent(last, last + REFRESH_NS, idle));
    assert!(!recent(last, last, REFRESH_NS));
    assert_eq!(deadline_ns(REFRESH_NS), REFRESH_NS);
    let mut stamp = last;
    unsafe {
        assert_eq!(
            remaining(&mut stamp, last + REFRESH_NS - 1, deadline_ns(idle)),
            idle + 1
        );
        assert_eq!(
            remaining(&mut stamp, last + REFRESH_NS + idle, deadline_ns(idle)),
            0
        );
    }
}

#[test]
fn refresh_and_expiry_linearize_in_both_orders() {
    let mut stamp = 100;
    unsafe {
        assert_eq!(record(&mut stamp, 200, false, || {}), Touch::Live);
        assert_eq!(remaining(&mut stamp, 199, 100), 100);
        assert_eq!(record(&mut stamp, 180, false, || {}), Touch::Live);
        assert_eq!(remaining(&mut stamp, 250, 100), 50);
        assert_eq!(remaining(&mut stamp, 300, 100), 0);
        for armed in [false, true] {
            assert_eq!(record(&mut stamp, 301, armed, || panic!()), Touch::Retiring);
        }
    }
}

#[test]
fn reschedule_failure_claims_deletion_once_even_before_publication() {
    let mut lock = bpf_spin_lock::default();
    for mut stamp in [PENDING, 1] {
        unsafe {
            assert_eq!(
                expire(&mut lock, &mut stamp, 120, |left| {
                    assert_eq!(left, 120);
                    false
                }),
                Err(())
            );
            assert_eq!(stamp, RETIRING);
            assert_eq!(expire(&mut lock, &mut stamp, 120, |_| panic!()), Ok(false));
            assert_eq!(
                touch(&mut lock, &mut stamp, 1, true, || panic!()),
                Touch::Retiring
            );
        }
    }
}

#[test]
fn initializer_cannot_discard_a_published_timer_or_revive_a_failed_one() {
    let mut stamp = PENDING;
    let mut lock = bpf_spin_lock::default();
    unsafe {
        assert_eq!(remaining(&mut stamp, 1000, 10), 10);
        assert_eq!(
            touch(&mut lock, &mut stamp, 1, false, || panic!()),
            Touch::Pending
        );
        assert_eq!(touch(&mut lock, &mut stamp, 1, true, || {}), Touch::Live);
        assert!(!abandon(&mut lock, &mut stamp));
        stamp = PENDING;
        assert!(abandon(&mut lock, &mut stamp));
        assert!(!abandon(&mut lock, &mut stamp));
        assert_eq!(
            touch(&mut lock, &mut stamp, 1, true, || panic!()),
            Touch::Retiring
        );
    }
}
