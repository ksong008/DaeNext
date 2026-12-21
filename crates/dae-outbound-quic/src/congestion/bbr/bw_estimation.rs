// Adapted from quinn-proto 0.11.16, src/congestion/bbr (MIT, see LICENSE-MIT).
use std::time::{Duration, Instant};

// Upstream admits a sample only when it exceeds the previous maximum,
// so a scalar suffices for bandwidth. ACK height still needs a round filter.
#[derive(Clone, Debug, Default)]
pub(super) struct BandwidthEstimation {
    max: u64,
    acked: u64,
    acked_time: Option<Instant>,
    sent_time: Option<Instant>,
    send_rate: u64,
}

impl BandwidthEstimation {
    pub(super) fn on_sent(&mut self, now: Instant, bytes: u64) {
        if let Some(prev) = self.sent_time.replace(now) {
            self.send_rate = if now > prev {
                Self::bw_from_delta(bytes, now - prev)
            } else {
                u64::MAX
            };
        }
    }

    pub(super) fn on_ack(&mut self, now: Instant, bytes: u64, app_limited: bool) {
        self.acked += bytes;
        if let Some(prev) = self.acked_time.replace(now)
            && !app_limited
        {
            let delivered = Self::bw_from_delta(bytes, now.saturating_duration_since(prev));
            self.max = self.max.max(self.send_rate.min(delivered));
        }
    }

    pub(super) fn bytes_acked_this_window(&self) -> u64 {
        self.acked
    }
    pub(super) fn end_acks(&mut self) {
        self.acked = 0;
    }
    pub(super) fn get_estimate(&self) -> u64 {
        self.max
    }
    pub(super) fn bw_from_delta(bytes: u64, delta: Duration) -> u64 {
        bytes
            .saturating_mul(1_000_000_000)
            .checked_div(delta.as_nanos() as u64)
            .unwrap_or(0)
    }
}
