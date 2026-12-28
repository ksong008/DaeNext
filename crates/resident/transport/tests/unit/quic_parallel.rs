use super::*;

#[tokio::test]
async fn parallelism_is_a_shared_budget_with_an_idle_retirement_fence() {
    use ResidentRuntimeProfile::*;
    assert_eq!(limit(LowMemory, 4), 0);
    assert_eq!(limit(Balanced, 1), 0);
    assert_eq!(limit(Balanced, 4), 1);
    assert_eq!(limit(HighPerformance, 4), 3);
    let demand = Arc::<Demand>::default();
    let leases: Vec<_> = (0..8).map(|_| demand.choose(false, || 1)).collect();
    assert!(leases[..3].iter().all(|l| matches!(l, Stream::Primary(_))));
    assert_eq!(
        leases
            .iter()
            .filter(|l| matches!(l, Stream::Extra(_)))
            .count(),
        4
    );
    assert!(Extra::reserve(1).is_none());
    let extra = demand.0.lock().unwrap().extra.upgrade().unwrap();
    assert!(!extra.retire_if_idle(Instant::now() + IDLE * 4));
    drop(leases);
    assert!(!extra.retire_if_idle(Instant::now()));
    let held = extra.spill().unwrap();
    assert!(!extra.retire_if_idle(Instant::now() + IDLE * 4));
    drop(held);
    assert!(extra.retire_if_idle(Instant::now() + IDLE));
    assert!(extra.acquire(4).is_none());
    assert!(extra.spill().is_none());
    drop(extra);
    let second = Extra::reserve(1).unwrap();
    let demand = Arc::<Demand>::default();
    demand.0.lock().unwrap().extra = Arc::downgrade(&second);
    let _busy: Vec<_> = (0..3).map(|_| demand.primary()).collect();
    let deadline = AbsoluteDeadline::from_now(Instant::now(), Duration::from_secs(2));
    let (fallback, result) = demand
        .select(deadline, |_, _| async {
            Err::<(), _>("refused".to_owned())
        })
        .await;
    assert!(result.is_none());
    assert!(matches!(fallback, Stream::Primary(_)));
    drop(fallback);
    let pending = demand.select(deadline, |_, _| {
        std::future::pending::<Result<(), String>>()
    });
    assert!(
        time::timeout(Duration::from_millis(10), pending)
            .await
            .is_err()
    );
    assert_eq!(second.activity.lock().unwrap().users, 0);
    assert_eq!(demand.0.lock().unwrap().primary, 3);
    let (selected, result) = demand.select(deadline, |_, _| async { Ok(42u32) }).await;
    assert!(matches!(selected, Stream::Extra(_)));
    assert_eq!(result, Some(42));
    assert_eq!(second.activity.lock().unwrap().users, 1);
    drop(selected);
    assert_eq!(second.activity.lock().unwrap().users, 0);
}

#[test]
fn no_capacity_keeps_every_stream_on_the_primary() {
    let demand = Arc::<Demand>::default();
    let leases: Vec<_> = (0..12).map(|_| demand.choose(false, || 0)).collect();
    assert_eq!(demand.0.lock().unwrap().primary, 12);
    drop(leases);
    assert_eq!(demand.0.lock().unwrap().primary, 0);
}
