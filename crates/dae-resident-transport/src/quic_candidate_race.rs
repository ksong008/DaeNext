use std::collections::VecDeque;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Instant;

use dae_runtime_control::{AbsoluteDeadline, OwnerCancellation, OwnerCancellationSignal};
use futures_util::stream::{FuturesUnordered, StreamExt};

use dae_resident_core::{QuicCandidateRaceResourceProfile, RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE};

const QUIC_CANDIDATE_FAILURE_DETAIL_LIMIT: usize = 8;

#[derive(Debug)]
pub(crate) enum QuicCandidateAttemptFailure<E> {
    Retryable(E),
    Terminal(E),
}

#[derive(Debug)]
pub(crate) enum QuicCandidateRaceFailure<E> {
    Empty,
    Exhausted {
        candidate_count: usize,
        failures: Vec<(SocketAddr, E)>,
    },
    Deadline {
        candidate_count: usize,
        started_count: usize,
        failures: Vec<(SocketAddr, E)>,
    },
    Cancelled(OwnerCancellation),
    Terminal {
        candidate: SocketAddr,
        error: E,
    },
}

type QuicCandidateAttemptFuture<'a, T, E> = Pin<
    Box<dyn Future<Output = (SocketAddr, Result<T, QuicCandidateAttemptFailure<E>>)> + Send + 'a>,
>;

pub(crate) async fn race_quic_candidates<'a, T, E, F, Fut>(
    candidates: &[SocketAddr],
    deadline: AbsoluteDeadline,
    cancellation: &OwnerCancellationSignal,
    resources: QuicCandidateRaceResourceProfile,
    mut attempt: F,
) -> Result<T, QuicCandidateRaceFailure<E>>
where
    T: Send + 'a,
    E: Send + 'a,
    F: FnMut(SocketAddr, AbsoluteDeadline, OwnerCancellationSignal) -> Fut,
    Fut: Future<Output = Result<T, QuicCandidateAttemptFailure<E>>> + Send + 'a,
{
    if candidates.is_empty() {
        return Err(QuicCandidateRaceFailure::Empty);
    }

    let candidate_count = candidates.len();
    let max_in_flight = resources.max_in_flight().max(1).min(candidate_count);
    let candidate_wave_count = candidate_count.div_ceil(max_in_flight);
    let attempt_timeout = deadline
        .remaining_at(Instant::now())
        .and_then(|remaining| {
            remaining.checked_div(u32::try_from(candidate_wave_count).unwrap_or(u32::MAX))
        })
        .unwrap_or_default();
    let mut remaining = candidates.iter().copied().collect::<VecDeque<_>>();
    let mut attempts = FuturesUnordered::<QuicCandidateAttemptFuture<'a, T, E>>::new();
    let mut attempt_cancellations = Vec::with_capacity(max_in_flight);
    let mut failures = Vec::with_capacity(candidate_count.min(QUIC_CANDIDATE_FAILURE_DETAIL_LIMIT));
    let mut started_count = 0_usize;

    start_next_candidate(
        &mut remaining,
        &mut attempts,
        &mut attempt_cancellations,
        &mut attempt,
        deadline,
        attempt_timeout,
    );
    started_count += 1;
    let mut next_launch_at = Instant::now() + resources.stagger();

    loop {
        if attempts.is_empty() {
            if remaining.is_empty() {
                return Err(QuicCandidateRaceFailure::Exhausted {
                    candidate_count,
                    failures,
                });
            }
            start_next_candidate(
                &mut remaining,
                &mut attempts,
                &mut attempt_cancellations,
                &mut attempt,
                deadline,
                attempt_timeout,
            );
            started_count += 1;
            next_launch_at = Instant::now() + resources.stagger();
        }

        let can_launch = attempts.len() < max_in_flight && !remaining.is_empty();
        let launch_deadline = tokio::time::Instant::from_std(next_launch_at);
        let absolute_deadline = tokio::time::Instant::from_std(deadline.instant());
        tokio::select! {
            reason = cancellation.cancelled() => {
                cancel_and_drain_candidate_attempts(
                    &mut attempts,
                    &attempt_cancellations,
                    OwnerCancellation::CallerCancelled,
                ).await;
                return Err(QuicCandidateRaceFailure::Cancelled(reason));
            }
            _ = tokio::time::sleep_until(absolute_deadline) => {
                cancel_and_drain_candidate_attempts(
                    &mut attempts,
                    &attempt_cancellations,
                    OwnerCancellation::DeadlineElapsed,
                ).await;
                return Err(QuicCandidateRaceFailure::Deadline {
                    candidate_count,
                    started_count,
                    failures,
                });
            }
            _ = tokio::time::sleep_until(launch_deadline), if can_launch => {
                start_next_candidate(
                    &mut remaining,
                    &mut attempts,
                    &mut attempt_cancellations,
                    &mut attempt,
                    deadline,
                    attempt_timeout,
                );
                started_count += 1;
                next_launch_at = Instant::now() + resources.stagger();
            }
            result = attempts.next() => {
                let Some((candidate, result)) = result else {
                    continue;
                };
                match result {
                    Ok(value) => {
                        cancel_and_drain_candidate_attempts(
                            &mut attempts,
                            &attempt_cancellations,
                            OwnerCancellation::CallerCancelled,
                        ).await;
                        return Ok(value);
                    }
                    Err(QuicCandidateAttemptFailure::Retryable(error)) => {
                        if failures.len() < QUIC_CANDIDATE_FAILURE_DETAIL_LIMIT {
                            failures.push((candidate, error));
                        }
                        if attempts.is_empty() && !remaining.is_empty() {
                            start_next_candidate(
                                &mut remaining,
                                &mut attempts,
                                &mut attempt_cancellations,
                                &mut attempt,
                                deadline,
                                attempt_timeout,
                            );
                            started_count += 1;
                            next_launch_at = Instant::now() + resources.stagger();
                        }
                    }
                    Err(QuicCandidateAttemptFailure::Terminal(error)) => {
                        cancel_and_drain_candidate_attempts(
                            &mut attempts,
                            &attempt_cancellations,
                            OwnerCancellation::CallerCancelled,
                        ).await;
                        return Err(QuicCandidateRaceFailure::Terminal { candidate, error });
                    }
                }
            }
        }
    }
}

fn start_next_candidate<'a, T, E, F, Fut>(
    remaining: &mut VecDeque<SocketAddr>,
    attempts: &mut FuturesUnordered<QuicCandidateAttemptFuture<'a, T, E>>,
    cancellations: &mut Vec<OwnerCancellationSignal>,
    attempt: &mut F,
    deadline: AbsoluteDeadline,
    attempt_timeout: std::time::Duration,
) -> bool
where
    T: Send + 'a,
    E: Send + 'a,
    F: FnMut(SocketAddr, AbsoluteDeadline, OwnerCancellationSignal) -> Fut,
    Fut: Future<Output = Result<T, QuicCandidateAttemptFailure<E>>> + Send + 'a,
{
    let Some(candidate) = remaining.pop_front() else {
        return false;
    };
    let cancellation = OwnerCancellationSignal::new();
    let now = Instant::now();
    let attempt_deadline = AbsoluteDeadline::at(
        now.checked_add(attempt_timeout)
            .unwrap_or_else(|| deadline.instant())
            .min(deadline.instant()),
    );
    let future = attempt(candidate, attempt_deadline, cancellation.clone());
    cancellations.push(cancellation);
    attempts.push(Box::pin(async move { (candidate, future.await) }));
    true
}

async fn cancel_and_drain_candidate_attempts<T, E>(
    attempts: &mut FuturesUnordered<QuicCandidateAttemptFuture<'_, T, E>>,
    cancellations: &[OwnerCancellationSignal],
    reason: OwnerCancellation,
) {
    for cancellation in cancellations {
        cancellation.cancel(reason);
    }
    let _ = tokio::time::timeout(RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE, async {
        while attempts.next().await.is_some() {}
    })
    .await;
}

#[cfg(test)]
#[path = "../tests/unit/quic_candidate_race/tests.rs"]
mod tests;
