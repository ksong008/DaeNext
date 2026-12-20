use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

const UNLIMITED_SESSION_LIMIT: usize = 0;
/// Fallback and proxied admission estimate, in bytes per new session.
pub const UDP_SESSION_RESERVATION_BYTES: usize = 128 * 1024;
/// Admission estimate for a new direct session with a live memory sample.
pub const UDP_DIRECT_SESSION_RESERVATION_BYTES: usize = 64 * 1024;
const DEFAULT_AUTOMATIC_RESOURCE_BUDGET: usize = 128 * 1024 * 1024;
const INCOMPLETE_SAMPLE: usize = 1 << (usize::BITS - 1);
const SAMPLE_LIMIT_MASK: usize = INCOMPLETE_SAMPLE - 1;

#[derive(Clone, Debug)]
pub struct ResidentUdpSessionAdmission {
    state: Arc<ResidentUdpSessionAdmissionState>,
}

#[derive(Debug)]
struct ResidentUdpSessionAdmissionState {
    limit: AtomicUsize,
    resource_budget: AtomicUsize,
    automatic_limit: AtomicUsize,
    memory_pressure: AtomicBool,
    growth: Mutex<UdpSessionGrowth>,
    current: AtomicUsize,
    peak: AtomicUsize,
    rejected: AtomicU64,
}

#[derive(Debug, Default)]
struct UdpSessionGrowth {
    admitted_bytes: u64,
    previous_sample_bytes: u64,
    remaining_bytes: Option<u64>,
    cgroup_pressure: bool,
}

#[derive(Debug)]
pub struct ResidentUdpSessionPermit {
    state: Arc<ResidentUdpSessionAdmissionState>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentUdpSessionAdmissionError {
    pub current: usize,
    pub limit: Option<usize>,
}

impl ResidentUdpSessionAdmission {
    pub fn new(limit: Option<usize>) -> Self {
        Self {
            state: Arc::new(ResidentUdpSessionAdmissionState {
                limit: AtomicUsize::new(normalize_limit(limit)),
                resource_budget: AtomicUsize::new(DEFAULT_AUTOMATIC_RESOURCE_BUDGET),
                automatic_limit: AtomicUsize::new(INCOMPLETE_SAMPLE | SAMPLE_LIMIT_MASK),
                memory_pressure: AtomicBool::new(false),
                growth: Mutex::default(),
                current: AtomicUsize::new(0),
                peak: AtomicUsize::new(0),
                rejected: AtomicU64::new(0),
            }),
        }
    }

    pub fn set_limit(&self, limit: Option<usize>) {
        self.state
            .limit
            .store(normalize_limit(limit), Ordering::Release);
    }

    pub fn set_resource_budget(&self, bytes: usize) {
        self.state
            .resource_budget
            .store(bytes.max(UDP_SESSION_RESERVATION_BYTES), Ordering::Release);
    }

    pub fn set_memory_pressure(&self, pressured: bool) {
        self.state
            .memory_pressure
            .store(pressured, Ordering::Release);
    }

    /// Updates the sampled automatic limit. A configured limit remains authoritative.
    pub fn set_automatic_limit(&self, limit: Option<usize>, complete: bool) {
        let sampled = limit.unwrap_or(SAMPLE_LIMIT_MASK).min(SAMPLE_LIMIT_MASK);
        self.state.automatic_limit.store(
            sampled | if complete { 0 } else { INCOMPLETE_SAMPLE },
            Ordering::Release,
        );
    }

    pub fn admitted_bytes(&self) -> u64 {
        self.state
            .growth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .admitted_bytes
    }

    pub fn refresh_sample(
        &self,
        limit: Option<usize>,
        complete: bool,
        memory: Option<(u64, u64)>,
        cgroup_pressure: Option<bool>,
    ) {
        let mut growth = self
            .state
            .growth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.set_automatic_limit(limit, complete);
        if let Some(pressure) = cgroup_pressure {
            growth.cgroup_pressure = pressure;
        }
        if let Some((sampled_admitted_bytes, available_bytes)) = memory {
            // Starts since the previous sample may still be setting up, or may
            // have happened during this read. Keep room for both until the next read.
            let recently_admitted = growth
                .admitted_bytes
                .saturating_sub(growth.previous_sample_bytes);
            growth.remaining_bytes = Some(available_bytes.saturating_sub(recently_admitted));
            growth.previous_sample_bytes = sampled_admitted_bytes;
        }
    }

    pub fn memory_pressured(&self) -> bool {
        self.state.memory_pressure.load(Ordering::Acquire)
            || self
                .state
                .growth
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .cgroup_pressure
    }

    fn effective_limit(&self, fixed_limit: Option<usize>) -> usize {
        fixed_limit.unwrap_or_else(|| {
            let sampled = self.state.automatic_limit.load(Ordering::Acquire);
            let ceiling = sampled & SAMPLE_LIMIT_MASK;
            if sampled & INCOMPLETE_SAMPLE == 0 {
                ceiling
            } else {
                let budget = self.state.resource_budget.load(Ordering::Acquire)
                    / UDP_SESSION_RESERVATION_BYTES;
                budget.min(ceiling)
            }
        })
    }

    pub fn configured_limit(&self) -> Option<usize> {
        denormalize_limit(self.state.limit.load(Ordering::Acquire))
    }

    pub fn current(&self) -> usize {
        self.state.current.load(Ordering::Acquire)
    }

    pub fn rejected(&self) -> u64 {
        self.state.rejected.load(Ordering::Relaxed)
    }

    pub fn try_acquire(
        &self,
    ) -> Result<ResidentUdpSessionPermit, ResidentUdpSessionAdmissionError> {
        self.try_acquire_with_cost(UDP_DIRECT_SESSION_RESERVATION_BYTES as u64)
    }

    pub fn try_acquire_proxy(
        &self,
    ) -> Result<ResidentUdpSessionPermit, ResidentUdpSessionAdmissionError> {
        self.try_acquire_with_cost(UDP_SESSION_RESERVATION_BYTES as u64)
    }

    fn try_acquire_with_cost(
        &self,
        bytes: u64,
    ) -> Result<ResidentUdpSessionPermit, ResidentUdpSessionAdmissionError> {
        let mut growth = self
            .state
            .growth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut current = self.state.current.load(Ordering::Acquire);
        loop {
            let normalized_limit = self.state.limit.load(Ordering::Acquire);
            let limit = self.effective_limit(denormalize_limit(normalized_limit));
            if self.state.memory_pressure.load(Ordering::Acquire)
                || growth.cgroup_pressure
                || growth
                    .remaining_bytes
                    .is_some_and(|remaining| remaining < bytes)
            {
                return Err(self.reject(current, normalized_limit));
            }
            let Some(next) = current.checked_add(1) else {
                return Err(self.reject(current, normalized_limit));
            };
            if next > limit {
                return Err(self.reject(current, normalized_limit));
            }
            match self.state.current.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    growth.admitted_bytes = growth.admitted_bytes.saturating_add(bytes);
                    if let Some(remaining) = growth.remaining_bytes.as_mut() {
                        *remaining -= bytes;
                    }
                    self.state.peak.fetch_max(next, Ordering::Relaxed);
                    return Ok(ResidentUdpSessionPermit {
                        state: Arc::clone(&self.state),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    fn reject(&self, current: usize, normalized_limit: usize) -> ResidentUdpSessionAdmissionError {
        self.state.rejected.fetch_add(1, Ordering::Relaxed);
        ResidentUdpSessionAdmissionError {
            current,
            limit: denormalize_limit(normalized_limit),
        }
    }

    pub fn snapshot(&self) -> Value {
        let limit = self.configured_limit();
        let sample = self.state.automatic_limit.load(Ordering::Acquire);
        let growth = self
            .state
            .growth
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        json!({
            "mode": if limit.is_some() { "fixed" } else { "automatic" },
            "fixedLimit": limit,
            "effectiveLimit": self.effective_limit(limit),
            "resourceBudgetBytes": self.state.resource_budget.load(Ordering::Acquire),
            "sampleComplete": sample & INCOMPLETE_SAMPLE == 0,
            "sampledCeiling": sample & SAMPLE_LIMIT_MASK,
            "reservationBytesPerSession": UDP_SESSION_RESERVATION_BYTES,
            "directReservationBytesPerSession": UDP_DIRECT_SESSION_RESERVATION_BYTES,
            "memoryPressure": self.state.memory_pressure.load(Ordering::Acquire) || growth.cgroup_pressure,
            "growthBudgetRemainingBytes": growth.remaining_bytes,
            "current": self.current(),
            "peak": self.state.peak.load(Ordering::Relaxed),
            "rejected": self.state.rejected.load(Ordering::Relaxed),
            "scope": "resident-udp-manager",
        })
    }
}

impl ResidentUdpSessionPermit {
    pub fn current(&self) -> usize {
        self.state.current.load(Ordering::Acquire)
    }
}

impl Drop for ResidentUdpSessionPermit {
    fn drop(&mut self) {
        let _ = self
            .state
            .current
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current.saturating_sub(1))
            });
    }
}

fn normalize_limit(limit: Option<usize>) -> usize {
    limit.map_or(UNLIMITED_SESSION_LIMIT, |limit| limit.max(1))
}

fn denormalize_limit(limit: usize) -> Option<usize> {
    (limit != UNLIMITED_SESSION_LIMIT).then_some(limit)
}

#[cfg(test)]
#[path = "../tests/unit/session_admission/tests.rs"]
mod tests;
