use super::*;

fn key() -> SessionKey {
    SessionKey::Direct(UdpDirectSessionKey::new(
        "127.0.0.1:12345".parse().unwrap(),
        "192.0.2.1:12345".parse().unwrap(),
        0,
    ))
}

#[tokio::test]
async fn uncollected_completions_are_bounded_by_admission() {
    let admission = Arc::new(ResidentUdpSessionAdmission::new(Some(1)));
    let mut drivers = Drivers::default();
    let task = drivers.tasks.spawn(run_driver(
        key(),
        1,
        admission.try_acquire().unwrap(),
        async {},
    ));
    while !task.is_finished() {
        tokio::task::yield_now().await;
    }
    assert_eq!(admission.current(), 1);
    assert!(admission.try_acquire().is_err());
    assert_eq!(
        drivers
            .drain(time::Instant::now() + Duration::from_secs(1))
            .await,
        (0, 0)
    );

    assert_eq!(admission.current(), 0);
}

#[tokio::test]
async fn task_and_local_drivers_share_one_deadline_and_release_all_permits() {
    let admission = Arc::new(ResidentUdpSessionAdmission::new(Some(2)));
    let mut drivers = Drivers::default();
    let pending = |id| {
        run_driver(
            key(),
            id,
            admission.try_acquire().unwrap(),
            std::future::pending(),
        )
    };
    drivers.local.push(Box::pin(pending(1)));
    drivers.tasks.spawn(pending(2));
    assert!(admission.try_acquire().is_err());
    assert_eq!(
        drivers
            .drain(time::Instant::now() + Duration::from_millis(10))
            .await,
        (0, 2)
    );
    assert!(drivers.local.is_empty() && drivers.tasks.is_empty());
    assert_eq!(admission.current(), 0);
}

#[tokio::test]
async fn protocol_panics_are_isolated_and_both_kinds_are_counted() {
    let admission = Arc::new(ResidentUdpSessionAdmission::new(Some(2)));
    let mut drivers = Drivers::default();
    let fails = |id| {
        run_driver(key(), id, admission.try_acquire().unwrap(), async {
            panic!("protocol failed")
        })
    };
    drivers.local.push(Box::pin(fails(1)));
    drivers.tasks.spawn(fails(2));
    assert_eq!(
        drivers
            .drain(time::Instant::now() + Duration::from_secs(1))
            .await,
        (2, 0)
    );
    assert_eq!(admission.current(), 0);
}

#[tokio::test]
async fn dropping_drivers_aborts_tracked_tasks_and_releases_both_permits() {
    let admission = Arc::new(ResidentUdpSessionAdmission::new(Some(2)));
    let mut drivers = Drivers::default();
    let pending = |id| {
        run_driver(
            key(),
            id,
            admission.try_acquire().unwrap(),
            std::future::pending(),
        )
    };
    drivers.local.push(Box::pin(pending(1)));
    let task = drivers.tasks.spawn(pending(2));
    drop(drivers);
    time::timeout(Duration::from_secs(1), async {
        while !task.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(admission.current(), 0);
}
