use std::sync::atomic::{AtomicUsize, Ordering};

pub(crate) fn update_high_water(high_water: &AtomicUsize, value: usize) {
    let mut current = high_water.load(Ordering::Relaxed);
    while value > current {
        match high_water.compare_exchange_weak(current, value, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
    }
}

/// Shared counters only. Each transport owns its shutdown and cancellation policy.
#[derive(Default)]
pub(crate) struct EndpointDrainMetrics {
    requested: AtomicUsize,
    completed: AtomicUsize,
    timed_out: AtomicUsize,
}

impl EndpointDrainMetrics {
    pub(crate) fn begin(&self, requested: usize) {
        self.requested.store(requested, Ordering::Release);
        self.completed.store(0, Ordering::Release);
        self.timed_out.store(0, Ordering::Release);
    }

    pub(crate) fn finish(&self, report: crate::quic_endpoint::QuicEndpointDrainReport) {
        self.requested.store(report.requested(), Ordering::Release);
        self.completed.store(report.completed(), Ordering::Release);
        self.timed_out.store(report.timed_out(), Ordering::Release);
    }

    pub(crate) fn cancel(&self, requested: usize) {
        self.timed_out.store(requested, Ordering::Release);
    }

    pub(crate) fn snapshot(&self) -> serde_json::Value {
        serde_json::json!({
            "requested": self.requested.load(Ordering::Acquire),
            "completed": self.completed.load(Ordering::Acquire),
            "timedOut": self.timed_out.load(Ordering::Acquire),
        })
    }
}
