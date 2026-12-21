use super::*;
use TcpAdmissionMemoryPressure::{Clear, Hold, Pause};

#[tokio::test]
async fn automatic_admission_grows_to_sampled_ceiling_and_falls_back() {
    let admission = ResidentTcpAdmission::new(4, Arc::new(ResidentDataplaneMetrics::default()));
    admission.set_policy(4, true);
    let mut held = Vec::new();
    for _ in 0..80 {
        admission.refresh_limit(Some(100), true, Clear);
        held.push(
            futures_util::FutureExt::now_or_never(admission.acquire())
                .unwrap()
                .unwrap(),
        );
    }
    admission.refresh_limit(Some(100), true, Clear);
    assert!(admission.snapshot()["limit"].as_u64().unwrap() > 64);
    admission.set_policy(4, true);
    assert!(admission.snapshot()["limit"].as_u64().unwrap() > 64);
    admission.refresh_limit(Some(10), true, Clear);
    assert_eq!(admission.snapshot()["limit"], 10);
    assert_eq!(admission.snapshot()["used"], 80);
    admission.refresh_limit(Some(100), false, Hold);
    assert_eq!(admission.snapshot()["limit"], 4);
    assert_eq!(admission.snapshot()["used"], 80);
    drop(held);
}

#[tokio::test]
async fn automatic_limit_expands_and_pressure_preserves_existing_flows() {
    let admission = ResidentTcpAdmission::new(4, Arc::new(ResidentDataplaneMetrics::default()));
    admission.set_policy(4, true);
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(admission.acquire().await.unwrap());
    }
    admission.refresh_limit(Some(20), true, Hold);
    assert_eq!(admission.snapshot()["limit"], 4);
    admission.refresh_limit(Some(20), true, Clear);
    assert_eq!(admission.snapshot()["limit"], 5);
    let fifth = admission.acquire().await.unwrap();
    admission.refresh_limit(Some(20), true, Pause);
    assert_eq!(admission.snapshot()["memoryPressure"], true);
    let mut waiting = Box::pin(admission.acquire());
    assert!(futures_util::poll!(waiting.as_mut()).is_pending());
    assert_eq!(admission.snapshot()["used"], 5);
    admission.refresh_limit(Some(20), true, Hold);
    assert!(futures_util::poll!(waiting.as_mut()).is_pending());
    admission.refresh_limit(None, false, Hold);
    assert_eq!(admission.snapshot()["limit"], 0);
    admission.refresh_limit(Some(20), true, Clear);
    assert_eq!(admission.snapshot()["memoryPressure"], false);
    assert_eq!(admission.snapshot()["limit"], 6);
    assert!(waiting.await.is_ok());
    drop(fifth);
    drop(held.pop());
    admission.set_policy(7, false);
    admission.refresh_limit(Some(20), false, Pause);
    assert_eq!(admission.snapshot()["limit"], 0);
    assert_eq!(admission.snapshot()["configuredLimit"], 7);
    assert_eq!(admission.snapshot()["memoryPressure"], true);
    admission.set_policy(4, true);
    assert_eq!(admission.snapshot()["limit"], 0);
    assert_eq!(admission.snapshot()["memoryPressure"], true);
    drop(held);
}

#[tokio::test]
async fn lowering_tcp_limit_keeps_existing_reservations_and_grants_fifo_after_returns() {
    let admission = ResidentTcpAdmission::new(3, Arc::new(ResidentDataplaneMetrics::default()));
    let first = admission.acquire().await.unwrap();
    let second = admission.acquire().await.unwrap();
    let third = admission.acquire().await.unwrap();
    let mut wait1 = Box::pin(admission.acquire());
    let mut wait2 = Box::pin(admission.acquire());
    assert!(futures_util::poll!(wait1.as_mut()).is_pending());
    assert!(futures_util::poll!(wait2.as_mut()).is_pending());
    admission.set_limit(1);
    drop(first);
    assert!(futures_util::poll!(wait1.as_mut()).is_pending());
    drop(second);
    assert!(futures_util::poll!(wait1.as_mut()).is_pending());
    assert_eq!(admission.snapshot()["used"], 1);
    drop(third);
    let granted1 = wait1.await.unwrap();
    assert!(futures_util::poll!(wait2.as_mut()).is_pending());
    drop(granted1);
    drop(wait2.await.unwrap());
    assert_eq!(admission.snapshot()["used"], 0);
    assert_eq!(admission.snapshot()["waiters"], 0);
}

#[tokio::test]
async fn tcp_waiter_cancellation_before_and_after_grant_releases_exactly_once() {
    let admission = ResidentTcpAdmission::new(3, Arc::new(ResidentDataplaneMetrics::default()));
    let held = (
        admission.acquire().await.unwrap(),
        admission.acquire().await.unwrap(),
        admission.acquire().await.unwrap(),
    );
    let mut first = Box::pin(admission.acquire());
    let mut middle = Box::pin(admission.acquire());
    let mut last = Box::pin(admission.acquire());
    for wait in [&mut first, &mut middle, &mut last] {
        assert!(futures_util::poll!(wait.as_mut()).is_pending());
    }
    assert!(
        admission.acquire().await.is_err(),
        "waiter queue must be bounded"
    );
    drop(middle);
    drop(first);
    drop(held.0); // Grant last but do not poll its receiver.
    assert_eq!(admission.snapshot()["used"], 3);
    drop(last);
    assert_eq!(admission.snapshot()["used"], 2);
    drop((held.1, held.2));
    assert_eq!(admission.snapshot()["used"], 0);
    assert_eq!(admission.snapshot()["waiters"], 0);
}

#[tokio::test]
async fn tcp_limit_updates_are_shared_and_close_wakes_all_waiters() {
    let admission = ResidentTcpAdmission::new(1, Arc::new(ResidentDataplaneMetrics::default()));
    let next_generation = admission.clone();
    let held = admission.acquire().await.unwrap();
    let mut wait = Box::pin(next_generation.acquire());
    assert!(futures_util::poll!(wait.as_mut()).is_pending());
    next_generation.set_limit(2);
    let granted = wait.await.unwrap();
    assert_eq!(admission.snapshot()["used"], 2);
    let mut wait = Box::pin(admission.acquire());
    assert!(futures_util::poll!(wait.as_mut()).is_pending());
    next_generation.close();
    assert!(wait.await.is_err());
    assert!(admission.acquire().await.is_err());
    drop((held, granted));
    assert_eq!(admission.snapshot()["used"], 0);
}

#[tokio::test]
async fn fixed_pressure_pause_survives_reload_and_resumes_fifo() {
    let admission = ResidentTcpAdmission::new(3, Arc::new(ResidentDataplaneMetrics::default()));
    let held = admission.acquire().await.unwrap();
    admission.refresh_limit(Some(0), true, Clear);
    assert_eq!(admission.snapshot()["limit"], 3);
    admission.refresh_limit(Some(20), true, Pause);
    let mut first = Box::pin(admission.acquire());
    let mut cancelled = Box::pin(admission.acquire());
    let mut last = Box::pin(admission.acquire());
    for waiter in [&mut first, &mut cancelled, &mut last] {
        assert!(futures_util::poll!(waiter.as_mut()).is_pending());
    }
    drop(cancelled);
    admission.set_policy(8, true);
    admission.set_policy(2, false);
    admission.refresh_limit(None, false, Hold);
    assert_eq!(admission.snapshot()["used"], 1);
    assert_eq!(admission.snapshot()["limit"], 0);
    assert_eq!(admission.snapshot()["waiters"], 2);
    assert!(futures_util::poll!(first.as_mut()).is_pending());
    admission.refresh_limit(Some(1), true, Clear);
    assert_eq!(admission.snapshot()["memoryPressure"], false);
    assert_eq!(admission.snapshot()["limit"], 2);
    let granted = first.await.unwrap();
    assert!(futures_util::poll!(last.as_mut()).is_pending());
    drop(held);
    let final_permit = last.await.unwrap();
    admission.refresh_limit(None, false, Pause);
    let mut waiter = Box::pin(admission.acquire());
    assert!(futures_util::poll!(waiter.as_mut()).is_pending());
    drop((granted, final_permit));
    assert!(futures_util::poll!(waiter.as_mut()).is_pending());
    admission.close();
    assert!(waiter.await.is_err());
    assert_eq!(admission.snapshot()["used"], 0);
}
