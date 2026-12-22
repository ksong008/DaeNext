use crate::{Duration, Instant};

// A single tiny delivery sample after a long download can leave an
// application with less than a send batch in flight. Use actual recent
// delivery, not the lifetime maximum, to bound a short-path probe.
#[derive(Clone, Default, Debug)]
pub(super) struct BatchWindow {
    pub(super) short_path: bool,
    pub(super) congestion: Option<Instant>,
    start: Option<Instant>,
    bytes: u64,
    floor: u64,
}

impl BatchWindow {
    pub(super) fn reset(&mut self) {
        self.start = None;
        self.bytes = 0;
        self.floor = 0;
    }

    pub(super) fn observe(&mut self, now: Instant, bytes: u64, mtu: u64, eligible: bool) -> u64 {
        if !eligible
            || !self.short_path
            || self.congestion.is_some_and(|loss| {
                now.saturating_duration_since(loss) < Duration::from_millis(250)
            })
        {
            self.reset();
            return 0;
        }
        let elapsed = now.saturating_duration_since(*self.start.get_or_insert(now));
        self.bytes = self.bytes.saturating_add(bytes);
        if elapsed >= Duration::from_millis(2) {
            // One millisecond of delivery, at most one GSO batch. Forget
            // stale samples across application pauses and long ACK gaps.
            self.floor = if elapsed <= Duration::from_millis(10) {
                self.bytes.saturating_mul(1000) / elapsed.as_micros() as u64
            } else {
                0
            };
            self.bytes = 0;
            self.start = Some(now);
        }
        self.floor.min(64 * mtu)
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/batch_window.rs"]
mod tests;
