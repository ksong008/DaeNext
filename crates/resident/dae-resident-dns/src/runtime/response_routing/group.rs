use super::*;
use futures_util::{StreamExt, stream::FuturesUnordered};

use std::time::Duration;
use tokio::sync::oneshot;

// One very wide group must not monopolize all speculative capacity.
const MAX_PARALLEL: usize = 16;
// Leave room for ordinary jitter even when the recent RTT is sub-millisecond.
const MIN_REDIRECT_WAIT: Duration = Duration::from_millis(25);

struct Live<'a> {
    index: usize,
    health: &'a health::Health,
    attempt: health::Attempt,
    started: time::Instant,
    interrupt: Option<oneshot::Sender<()>>,
    truncated: Option<Arc<AtomicBool>>,
}

impl Live<'_> {
    fn transfer_at(&self, deadline: time::Instant, left: usize) -> time::Instant {
        let timeout = (2 * self.attempt.gap).max(Duration::from_millis(1500));
        let share = deadline.saturating_duration_since(self.started) / (left as u32 + 1);
        self.started + timeout.min(share)
    }
}

impl<'a> Query<'a> {
    pub(super) async fn group(
        &self,
        group: &upstream_model::ResidentDnsUpstreamGroup,
        trace: Option<&mut ResidentDnsTraceSummary>,
        admission: budget::Request,
        first: Arc<budget::Lease>,
        remaining: usize,
    ) -> Candidate<'a> {
        let stats = &self.plan.cache.activity;
        stats.races.fetch_add(1, Relaxed);
        let mut order: Vec<_> = group.members.iter().enumerate().collect();
        if group.staggered || admission.background {
            // Snapshot once so concurrent completions cannot change the sort order.
            order.sort_by_cached_key(|(_, u)| u.target.resolved_addrs.health.rank());
        }
        let mut pending = order.into_iter();
        let mut running = FuturesUnordered::new();
        let mut active = Vec::<Live<'_>>::new();
        let mut fallback: Option<(Candidate<'a>, Option<ResidentDnsTraceSummary>)> = None;
        let mut primary = Some(first);
        let mut next = time::Instant::now();
        let deadline = self.context.deadline();
        let mut redirect_by = None;
        let mut redirect_index = usize::MAX;
        let mut preferred = None;
        let mut best = usize::MAX;
        let mut started_count = 0;
        loop {
            let mut wake = None;
            let mut blocked = false;
            if redirect_by.is_some_and(|by| time::Instant::now() >= by) && preferred.is_none() {
                break;
            }
            while preferred.is_none() && pending.len() != 0 && time::Instant::now() < deadline {
                if !active.is_empty() && group.staggered && time::Instant::now() < next {
                    wake = Some(next);
                    break;
                }
                // A group redirect already provides a usable next stage.
                // Never queue behind another lease while holding it up.
                if active.is_empty() && redirect_by.is_some() && primary.is_none() {
                    break;
                }
                let slot = if active.is_empty() {
                    match primary.take() {
                        Some(held) => held,
                        None => admission.first(deadline).await?,
                    }
                } else if let Some(slot) = (active.len() < MAX_PARALLEL)
                    .then(|| admission.extra())
                    .flatten()
                {
                    slot
                } else {
                    // No amplification available. A silent request must leave
                    // time for serial failover, even at the hard watermark.
                    wake =
                        Some(active[0].transfer_at(deadline, pending.len().div_ceil(active.len())));
                    blocked = true;
                    break;
                };
                let Some((index, upstream)) = pending.next() else {
                    break;
                };
                let health = &upstream.target.resolved_addrs.health;
                let Some(attempt) = health.begin() else {
                    if active.is_empty() {
                        primary = Some(slot)
                    }
                    continue;
                };
                let started = time::Instant::now();
                next = started + attempt.gap;
                let (interrupt, mut cutoff) = oneshot::channel();
                let truncated = group.staggered.then(|| Arc::new(AtomicBool::new(false)));
                active.push(Live {
                    truncated: truncated.clone(),
                    index,
                    health,
                    attempt,
                    started,
                    interrupt: Some(interrupt),
                });
                let mut summary = trace.as_deref().cloned();
                let secondary = started_count > 0;
                started_count += 1;
                running.push(GROUPED.scope(truncated, async move {
                    if secondary {
                        stats.secondary_started.fetch_add(1, Relaxed);
                    }
                    let work = self.candidate(Some(upstream), summary.as_mut(), remaining);
                    let result = tokio::select! {
                        biased;
                        result = budget::scoped(Some(Arc::clone(&slot)), work) => result,
                        _ = &mut cutoff => Err(Failure { kind:Kind::Deadline,
                            message: "DNS upstream serial failover timeout".into(),
                            stale: true,
                        }),
                    };
                    (index, result, summary, slot, secondary)
                }));
                if admission.background {
                    break;
                }
            }
            if active.is_empty()
                || preferred.is_some_and(|until| {
                    time::Instant::now() >= until || !active.iter().any(|a| a.index < best)
                })
            {
                break;
            }
            let wake = wake.into_iter().chain(redirect_by).min();
            let Some((index, result, summary, slot, secondary)) = (tokio::select! {
                biased;
                done = running.next() => done,
                _ = time::sleep_until(preferred.or(wake).unwrap_or(deadline).min(deadline)) => {
                    if preferred.is_some() || redirect_by.is_some_and(|by| time::Instant::now() >= by) {break;}
                    if time::Instant::now() >= deadline {
                        for live in &active {
                            live.health.failed(live.attempt);
                        }
                        fallback.get_or_insert((Err(Failure { kind:Kind::Deadline,
                            message: "DNS upstream group deadline expired".into(),
                            stale: true,
                        }), None));
                        break;
                    }
                    if blocked && let Some(stop) = active[0].interrupt.take() {
                        budget::handoff();
                        let _ = stop.send(());
                    }
                    continue;
                }
            }) else {
                break;
            };
            let position = active
                .iter()
                .position(|l| l.index == index)
                .ok_or_else(|| "DNS attempt disappeared".to_owned())?;
            let live = active.remove(position);
            if matches!(&result, Ok(Decision::Final(answer)) if answer.eligible()) {
                live.health.success(live.attempt, live.started.elapsed());
                if group.ordered && index > 0 && active.iter().any(|a| a.index < index) {
                    if index < best {
                        preferred.get_or_insert_with(|| {
                            (time::Instant::now()
                                + group.members[0]
                                    .target
                                    .resolved_addrs
                                    .health
                                    .preference_wait())
                            .min(deadline)
                        });
                        best = index;
                        fallback = Some((result, summary));
                    }
                    continue;
                }
                if best < index {
                    break;
                }
                if group.staggered {
                    for other in &active {
                        // Waiting for a legitimate TCP fallback is not
                        // evidence of a slow or unresponsive UDP peer.
                        if other
                            .truncated
                            .as_ref()
                            .is_some_and(|flag| flag.load(Relaxed))
                        {
                            continue;
                        }
                        other
                            .health
                            .slow_cancel(other.attempt, other.started.elapsed())
                    }
                }
                if secondary {
                    stats.secondary_wins.fetch_add(1, Relaxed);
                }
                fallback = Some((result, summary));
                break;
            }
            if let Ok(Decision::Redirect { usable, .. }) = &result {
                if *usable {
                    live.health.success(live.attempt, live.started.elapsed());
                }
                if preferred.is_none() {
                    // Estimate the sibling's RTT, not the fast redirecting
                    // member's. Further redirects must not extend the window.
                    redirect_by.get_or_insert_with(|| {
                        let now = time::Instant::now();
                        let sibling_wait = active
                            .iter()
                            .map(|a| a.health.preference_wait())
                            .chain(
                                pending
                                    .as_slice()
                                    .first()
                                    .map(|(_, u)| u.target.resolved_addrs.health.preference_wait()),
                            )
                            .max()
                            .unwrap_or_default();
                        now + sibling_wait
                            .max(MIN_REDIRECT_WAIT)
                            .min(deadline.saturating_duration_since(now) / 2)
                    });
                    if redirect_index == usize::MAX || (group.ordered && index < redirect_index) {
                        redirect_index = index;
                        fallback = Some((result, summary));
                    }
                }
            } else {
                if result.as_ref().is_err_and(|error| error.stale) {
                    live.health.failed(live.attempt)
                }
                if preferred.is_none()
                    && fallback
                        .as_ref()
                        .is_none_or(|(old, _)| failure_priority(&result) > failure_priority(old))
                {
                    fallback = Some((result, summary));
                }
            }
            // If an aborted cross-runtime handshake still owns a clone, its
            // charge survives until that task exits. Never lend it twice.
            if active.is_empty() && Arc::strong_count(&slot) == 1 {
                primary = Some(slot)
            }
            next = time::Instant::now();
            if admission.background {
                break;
            }
        }
        let (result, summary) =
            fallback.ok_or_else(|| Kind::Capacity.error("no DNS candidate available"))?;
        if let (Some(t), Some(winner)) = (trace, summary) {
            *t = winner;
        }
        result
    }
}
