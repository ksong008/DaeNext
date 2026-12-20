use super::entries::remove_expired_batch;
use super::*;
use std::{mem::DropGuard, sync::MutexGuard, time::Duration};

pub(super) fn lock_cache_shard(
    shard: &Mutex<ResidentDnsRuntimeCacheState>,
) -> MutexGuard<'_, ResidentDnsRuntimeCacheState> {
    match shard.lock() {
        Ok(state) => state,
        Err(poisoned) => {
            // Only a panic unwinding while this mutex is held poisons it;
            // ordinary upstream errors do not. Partially mutated entries and
            // deadlines cannot be trusted, so reset the entire shard, including
            // unexpired responses, deadlines and local statistics, before
            // clearing poison. Healthy shards and acquired Arc snapshots stay
            // valid. Subsequent misses need the upstream again and can fail if
            // it is unavailable. This cache owns no routing state: the separate
            // routing cache retains owners and their original expiry deadlines.
            let mut state = poisoned.into_inner();
            *state = ResidentDnsRuntimeCacheState::default();
            shard.clear_poison();
            state
        }
    }
}

impl ResidentDnsRuntimeCache {
    pub(crate) async fn maintain(&self, stop: dae_resident_core::SharedResidentStopSignal) {
        if self.maintenance_running.swap(true, Ordering::AcqRel) {
            return;
        }
        let _running = DropGuard::new((), |()| {
            self.maintenance_running.store(false, Ordering::Release);
        });
        let mut stopped = stop.listener();
        const SWEEP_BATCH: usize = 128;
        loop {
            if stop.load(Ordering::Acquire) {
                return;
            }
            let now = unix_now();
            let mut next = None;
            for shard in &self.shards {
                let mut state = lock_cache_shard(shard);
                remove_expired_batch(&mut state, now, SWEEP_BATCH);
                if let Some(expires_at) = state.deadlines.next_expiry() {
                    next = Some(next.map_or(expires_at, |old: i64| old.min(expires_at)));
                }
            }
            if next.is_some_and(|expires_at| expires_at <= now) {
                tokio::task::yield_now().await;
                continue;
            }
            let wait_until_due = async {
                if let Some(expires_at) = next {
                    let delay = expires_at.saturating_sub(unix_now()).max(0) as u64;
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                _ = stopped.cancelled() => return,
                _ = self.deadline_changed.notified() => {},
                _ = wait_until_due => {},
            }
        }
    }

    pub(super) fn sweep_all_if_due(&self, now_unix: i64) {
        let reserved = now_unix.saturating_add(DNS_RUNTIME_CACHE_SWEEP_INTERVAL_SECS);
        let Ok(previous) =
            self.next_sweep
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                    (next <= now_unix).then_some(reserved)
                })
        else {
            return;
        };
        // Reserve the scan so other writers do not all walk the shards. If the
        // scan unwinds, release its reservation for the next writer to retry.
        let reservation = DropGuard::new((), |()| {
            let _ = self.next_sweep.compare_exchange(
                reserved,
                previous,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        });
        #[cfg(test)]
        tests::interrupt_scan_if_requested(self);
        for shard in &self.shards {
            let mut state = lock_cache_shard(shard);
            sweep_expired_if_due(&mut state, now_unix);
        }
        DropGuard::dismiss(reservation);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/cache/maintenance/tests.rs"]
mod tests;
