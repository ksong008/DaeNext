use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::*;

#[tokio::test]
async fn staggered_candidate_race_uses_healthy_second_candidate_and_cancels_loser() {
    let first = SocketAddr::from(([192, 0, 2, 1], 443));
    let second = SocketAddr::from(([192, 0, 2, 2], 443));
    let loser_cancelled = Arc::new(AtomicUsize::new(0));
    let cancellation = OwnerCancellationSignal::new();
    let resources = QuicCandidateRaceResourceProfile::for_test(2, Duration::from_millis(5));

    let selected = race_quic_candidates(
        &[first, second],
        AbsoluteDeadline::from_now(Instant::now(), Duration::from_secs(1)),
        &cancellation,
        resources,
        {
            let loser_cancelled = Arc::clone(&loser_cancelled);
            move |candidate, _attempt_deadline, attempt_cancellation| {
                let loser_cancelled = Arc::clone(&loser_cancelled);
                async move {
                    if candidate == first {
                        attempt_cancellation.cancelled().await;
                        loser_cancelled.fetch_add(1, Ordering::Relaxed);
                        Err(QuicCandidateAttemptFailure::Retryable("cancelled"))
                    } else {
                        Ok(candidate)
                    }
                }
            }
        },
    )
    .await
    .unwrap();

    assert_eq!(selected, second);
    assert_eq!(loser_cancelled.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn candidate_race_never_exceeds_configured_width() {
    let candidates = (1..=4)
        .map(|last| SocketAddr::from(([192, 0, 2, last], 443)))
        .collect::<Vec<_>>();
    let active = Arc::new(AtomicUsize::new(0));
    let high_water = Arc::new(AtomicUsize::new(0));
    let cancellation = OwnerCancellationSignal::new();
    let resources = QuicCandidateRaceResourceProfile::for_test(2, Duration::from_millis(1));

    let error = race_quic_candidates(
        &candidates,
        AbsoluteDeadline::from_now(Instant::now(), Duration::from_millis(25)),
        &cancellation,
        resources,
        {
            let active = Arc::clone(&active);
            let high_water = Arc::clone(&high_water);
            move |_candidate, _attempt_deadline, attempt_cancellation| {
                let active = Arc::clone(&active);
                let high_water = Arc::clone(&high_water);
                async move {
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    high_water.fetch_max(current, Ordering::SeqCst);
                    attempt_cancellation.cancelled().await;
                    active.fetch_sub(1, Ordering::SeqCst);
                    Err::<SocketAddr, _>(QuicCandidateAttemptFailure::Retryable("cancelled"))
                }
            }
        },
    )
    .await
    .unwrap_err();

    assert!(matches!(error, QuicCandidateRaceFailure::Deadline { .. }));
    assert!(high_water.load(Ordering::SeqCst) <= 2);
    assert_eq!(active.load(Ordering::SeqCst), 0);
}
