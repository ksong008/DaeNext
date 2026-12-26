//! Passive state lives with one configured upstream, shared by its groups.
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::*};
use std::time::Duration;
use tokio::time::Instant;

const WINDOW: usize = 16;
const MAX: Duration = Duration::from_millis(800);
#[derive(Debug, Default)]
pub(crate) struct Health {
    samples: [AtomicU32; WINDOW],
    written: AtomicU32,
    completed: AtomicU32,
    hard: AtomicU32,
    slow: AtomicU32,
    // Low bit distinguishes an outstanding probe from a cooldown.
    until: AtomicU64,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Attempt {
    pub gap: Duration,
    version: u64,
}

fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

impl Health {
    pub(super) fn preference_wait(&self) -> Duration {
        self.p90()
            .unwrap_or(Duration::from_millis(200))
            .min(Duration::from_millis(200))
    }
    fn p90(&self) -> Option<Duration> {
        let n = (self.completed.load(Acquire) as usize).min(WINDOW);
        if n < 8 {
            return None;
        }
        let mut values = self.samples.each_ref().map(|s| s.load(Relaxed));
        values[..n].sort_unstable();
        let p90 = u64::from(values[(9 * n).div_ceil(10) - 1]);
        Some(Duration::from_millis(p90))
    }
    fn gap(&self) -> Duration {
        let Some(p90) = self.p90() else {
            return Duration::from_millis(300);
        };
        Duration::from_millis((p90.as_millis() as u64 * 6 / 5).clamp(150, 800))
    }

    pub(super) fn rank(&self) -> u8 {
        let until = self.until.load(Acquire);
        if until / 2 <= now_ms() {
            0
        } else if self.hard.load(Relaxed) >= 3 {
            2
        } else {
            1
        }
    }

    // Only claim a probe after admission. Merely sorting a list must not
    // consume the lease. Expired leases are reclaimed by the next real query.
    pub(super) fn begin(&self) -> Option<Attempt> {
        let now = now_ms();
        let mut version = self.until.load(Acquire);
        let mut gap = self.gap();
        if version != 0 {
            if version / 2 > now {
                if version & 1 == 1 {
                    return None;
                }
            } else {
                let token = (now + 3000) * 2 + 1;
                self.until
                    .compare_exchange(version, token, AcqRel, Acquire)
                    .ok()?;
                version = token;
                gap = MAX;
            }
        }
        Some(Attempt { gap, version })
    }

    pub(super) fn success(&self, attempt: Attempt, elapsed: Duration) {
        if self
            .until
            .compare_exchange(attempt.version, 0, AcqRel, Acquire)
            .is_err()
        {
            return;
        }
        self.hard.store(0, Relaxed);
        self.slow.store(0, Relaxed);
        let slot = self.written.fetch_add(1, Relaxed) as usize % WINDOW;
        self.samples[slot].store(elapsed.as_millis().clamp(1, 8000) as u32, Release);
        self.completed.fetch_add(1, Release);
    }

    pub(super) fn failed(&self, attempt: Attempt) {
        if self.until.load(Acquire) != attempt.version {
            return;
        }
        let failures = self.hard.fetch_add(1, Relaxed) + 1;
        if failures >= 3 {
            let delay = 30_000u64 << (failures - 3).min(2);
            let _ = self.until.compare_exchange(
                attempt.version,
                (now_ms() + delay) * 2,
                AcqRel,
                Acquire,
            );
        }
    }

    pub(super) fn slow_cancel(&self, attempt: Attempt, elapsed: Duration) {
        if elapsed < attempt.gap || self.until.load(Acquire) != attempt.version {
            return;
        }
        if attempt.version & 1 == 1 && self.hard.load(Relaxed) >= 3 {
            // A still silent half-open probe must not be retried every
            // three seconds merely because another upstream answered first.
            let _ = self.until.compare_exchange(
                attempt.version,
                (now_ms() + 30_000) * 2,
                AcqRel,
                Acquire,
            );
            return;
        }
        if self.slow.fetch_add(1, Relaxed) >= 5 && self.hard.load(Relaxed) < 3 {
            // A slow loser is only reordered. Its next probe gets the whole
            // observation window even when the learned local RTT is tiny.
            let _ = self.until.compare_exchange(
                attempt.version,
                (now_ms() + 10_000) * 2,
                AcqRel,
                Acquire,
            );
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/runtime/health.rs"]
mod tests;
