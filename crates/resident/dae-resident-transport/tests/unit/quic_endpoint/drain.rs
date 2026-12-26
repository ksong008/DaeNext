use std::time::Duration;

use super::*;

fn indexed_future(index: usize, delay: Duration) -> IndexedQuicEndpointFuture {
    Box::pin(async move {
        if !delay.is_zero() {
            time::sleep(delay).await;
        }
        index
    })
}

#[test]
fn peer_close_and_resource_release_share_the_existing_bounded_grace() {
    let started = time::Instant::now();
    let grace = Duration::from_millis(1_500);
    let (peer_close, resource_release) = quic_endpoint_drain_deadlines(started, grace);

    assert_eq!(peer_close.duration_since(started), grace / 2);
    assert_eq!(resource_release.duration_since(started), grace);
    assert!(peer_close < resource_release);
}

#[tokio::test]
async fn concurrent_idle_and_release_complete_under_the_shared_deadline() {
    let idle = (0..16)
        .map(|index| indexed_future(index, Duration::from_millis(30)))
        .collect();
    let released = (0..16)
        .map(|index| indexed_future(index, Duration::ZERO))
        .collect();
    let started = time::Instant::now();
    let report = wait_quic_endpoint_release_futures_until(
        16,
        idle,
        released,
        started + Duration::from_millis(100),
        started + Duration::from_millis(150),
        |_| {},
    )
    .await;

    assert_eq!(report.requested(), 16);
    assert_eq!(report.idle_completed(), 16);
    assert_eq!(report.completed(), 16);
    assert_eq!(report.forced_released(), 0);
    assert_eq!(report.timed_out(), 0);
    assert!(report.is_complete());
}

#[tokio::test]
async fn peer_close_timeout_is_distinct_from_verified_local_release() {
    let idle = vec![
        indexed_future(0, Duration::ZERO),
        indexed_future(1, Duration::from_millis(10)),
        indexed_future(2, Duration::from_secs(1)),
    ];
    let released = (0..3)
        .map(|index| indexed_future(index, Duration::ZERO))
        .collect();
    let started = time::Instant::now();
    let report = wait_quic_endpoint_release_futures_until(
        3,
        idle,
        released,
        started + Duration::from_millis(50),
        started + Duration::from_millis(100),
        |_| {},
    )
    .await;

    assert_eq!(report.idle_completed(), 2);
    assert_eq!(report.completed(), 3);
    assert_eq!(report.forced_released(), 1);
    assert_eq!(report.timed_out(), 0);
    assert!(report.is_complete());
}

#[tokio::test]
async fn unreleased_local_resource_still_fails_the_resource_deadline() {
    let idle = vec![indexed_future(0, Duration::from_secs(1))];
    let released = vec![indexed_future(0, Duration::from_secs(1))];
    let started = time::Instant::now();
    let report = wait_quic_endpoint_release_futures_until(
        1,
        idle,
        released,
        started + Duration::from_millis(10),
        started + Duration::from_millis(30),
        |_| {},
    )
    .await;

    assert_eq!(report.idle_completed(), 0);
    assert_eq!(report.completed(), 0);
    assert_eq!(report.forced_released(), 0);
    assert_eq!(report.timed_out(), 1);
    assert!(!report.is_complete());
}
