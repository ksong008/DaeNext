use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

trait ClockSource {
    fn wall_unix(&self) -> i64;
    fn monotonic(&self) -> Instant;
}

struct SystemClock;
impl ClockSource for SystemClock {
    fn wall_unix(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
            .unwrap_or(0)
    }
    fn monotonic(&self) -> Instant {
        Instant::now()
    }
}

// Keep the existing absolute-deadline indexes in a single process-local epoch.
// Only elapsed monotonic time advances this clock; NTP/manual wall changes do
// not change response, original-TTL, owner, sweep or reload expiration order.
struct CacheClock<S> {
    source: S,
    epoch: Instant,
    epoch_unix: i64,
}
impl<S: ClockSource> CacheClock<S> {
    fn new(source: S) -> Self {
        let epoch = source.monotonic();
        let epoch_unix = source.wall_unix();
        Self {
            source,
            epoch,
            epoch_unix,
        }
    }
    fn now(&self) -> i64 {
        self.epoch_unix.saturating_add(
            self.source
                .monotonic()
                .saturating_duration_since(self.epoch)
                .as_secs()
                .min(i64::MAX as u64) as i64,
        )
    }
}
fn clock() -> &'static CacheClock<SystemClock> {
    static CLOCK: OnceLock<CacheClock<SystemClock>> = OnceLock::new();
    CLOCK.get_or_init(|| CacheClock::new(SystemClock))
}
pub(crate) fn cache_now() -> i64 {
    clock().now()
}
pub(crate) fn instant_for(deadline: i64) -> Instant {
    let clock = clock();
    clock
        .epoch
        .checked_add(std::time::Duration::from_secs(
            deadline.saturating_sub(clock.epoch_unix).max(0) as u64,
        ))
        .unwrap_or(clock.epoch)
}
pub(crate) fn cache_epoch() -> Instant {
    clock().epoch
}

#[cfg(test)]
#[path = "../tests/unit/clock.rs"]
mod tests;
