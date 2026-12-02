use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use serde_json::{Value, json};

const UNLIMITED_SESSION_LIMIT: usize = 0;
/// Admission reservation estimate, not measured RSS: datagram scratch space plus
/// session/task overhead. Shared transport and queued payloads have separate budgets.
pub const UDP_SESSION_RESERVATION_BYTES: usize = 128 * 1024;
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
    current: AtomicUsize,
    peak: AtomicUsize,
    rejected: AtomicU64,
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
        let mut current = self.state.current.load(Ordering::Acquire);
        loop {
            let normalized_limit = self.state.limit.load(Ordering::Acquire);
            let limit = self.effective_limit(denormalize_limit(normalized_limit));
            if self.state.memory_pressure.load(Ordering::Acquire) {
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
        json!({
            "mode": if limit.is_some() { "fixed" } else { "automatic" },
            "fixedLimit": limit,
            "effectiveLimit": self.effective_limit(limit),
            "resourceBudgetBytes": self.state.resource_budget.load(Ordering::Acquire),
            "sampleComplete": sample & INCOMPLETE_SAMPLE == 0,
            "sampledCeiling": sample & SAMPLE_LIMIT_MASK,
            "reservationBytesPerSession": UDP_SESSION_RESERVATION_BYTES,
            "memoryPressure": self.state.memory_pressure.load(Ordering::Acquire),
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
mod tests {
    use super::*;

    #[test]
    fn profile_automatic_budget_allows_the_expanded_udp_limits() {
        use crate::ResidentRuntimeProfile;

        for (profile, maximum) in [
            (ResidentRuntimeProfile::LowMemory, 256),
            (ResidentRuntimeProfile::Balanced, 1_024),
            (ResidentRuntimeProfile::HighPerformance, 4_096),
        ] {
            let admission = ResidentUdpSessionAdmission::new(None);
            admission.set_resource_budget(profile.udp_session_resource_budget_bytes());
            assert_eq!(admission.effective_limit(None), maximum);
        }
    }

    #[test]
    fn automatic_fd_limit_preserves_sessions_and_fixed_override() {
        let admission = ResidentUdpSessionAdmission::new(None);
        let first = admission.try_acquire().unwrap();
        admission.set_automatic_limit(Some(0), true);
        assert!(admission.try_acquire().is_err());
        assert_eq!(admission.current(), 1);
        admission.set_limit(Some(3));
        let second = admission.try_acquire().unwrap();
        admission.set_limit(None);
        assert!(admission.try_acquire().is_err());
        admission.set_automatic_limit(Some(3), true);
        let third = admission.try_acquire().unwrap();
        drop((first, second, third));
        assert_eq!(admission.current(), 0);
    }

    #[test]
    fn complete_sampling_can_exceed_fallback_and_incomplete_sampling_cannot() {
        let admission = ResidentUdpSessionAdmission::new(None);
        admission.set_resource_budget(2 * UDP_SESSION_RESERVATION_BYTES);
        admission.set_automatic_limit(Some(6), true);
        let held: Vec<_> = (0..6).map(|_| admission.try_acquire().unwrap()).collect();
        assert!(admission.try_acquire().is_err());
        admission.set_automatic_limit(Some(4), false);
        assert_eq!(admission.effective_limit(None), 2);
        assert_eq!(admission.current(), 6);
        admission.set_resource_budget(3 * UDP_SESSION_RESERVATION_BYTES);
        assert_eq!(admission.effective_limit(None), 3);
        admission.set_automatic_limit(Some(1), false);
        assert_eq!(admission.effective_limit(None), 1);
        admission.set_automatic_limit(None, false);
        assert_eq!(admission.effective_limit(None), 3);
        drop(held);
        admission.set_automatic_limit(Some(6), true);
        assert!(admission.try_acquire().is_ok());
    }

    #[test]
    fn automatic_budget_and_pressure_preserve_existing_sessions_and_recover() {
        let admission = ResidentUdpSessionAdmission::new(None);
        admission.set_resource_budget(2 * UDP_SESSION_RESERVATION_BYTES);
        let first = admission.try_acquire().unwrap();
        let second = admission.try_acquire().unwrap();
        assert!(admission.try_acquire().is_err());
        admission.set_memory_pressure(true);
        drop(second);
        assert_eq!(first.current(), 1);
        assert!(admission.try_acquire().is_err());
        admission.set_memory_pressure(false);
        let replacement = admission.try_acquire().unwrap();
        admission.set_resource_budget(UDP_SESSION_RESERVATION_BYTES);
        assert_eq!(admission.current(), 2);
        assert!(admission.try_acquire().is_err());
        drop((first, replacement));
        assert!(admission.try_acquire().is_ok());
    }

    #[test]
    fn automatic_admission_does_not_reject_normal_session_counts() {
        let admission = ResidentUdpSessionAdmission::new(None);
        let permits: Vec<_> = (0..1024)
            .map(|_| admission.try_acquire().unwrap())
            .collect();
        assert_eq!(admission.current(), permits.len());
        drop(permits);
        assert_eq!(admission.current(), 0);
        assert_eq!(admission.snapshot()["mode"], "automatic");
    }

    #[test]
    fn fixed_admission_is_shared_and_releases_on_drop() {
        let admission = ResidentUdpSessionAdmission::new(Some(2));
        let first = admission.try_acquire().unwrap();
        let second = admission.try_acquire().unwrap();
        assert_eq!(
            admission.try_acquire().unwrap_err(),
            ResidentUdpSessionAdmissionError {
                current: 2,
                limit: Some(2),
            }
        );
        drop(first);
        assert_eq!(admission.current(), 1);
        drop(second);
        assert_eq!(admission.current(), 0);
        assert_eq!(admission.snapshot()["peak"], 2);
    }

    #[test]
    fn maximum_explicit_limit_remains_fixed() {
        let admission = ResidentUdpSessionAdmission::new(Some(usize::MAX));
        assert_eq!(admission.configured_limit(), Some(usize::MAX));
        assert_eq!(admission.snapshot()["mode"], "fixed");
    }

    #[test]
    fn changing_the_active_generation_limit_preserves_existing_permits() {
        let admission = ResidentUdpSessionAdmission::new(None);
        let retained = admission.try_acquire().unwrap();
        admission.set_limit(Some(1));
        assert!(admission.try_acquire().is_err());
        admission.set_limit(None);
        let extra = admission.try_acquire().unwrap();
        assert_eq!(admission.current(), 2);
        drop(retained);
        assert_eq!(admission.current(), 1);
        drop(extra);
        assert_eq!(admission.current(), 0);
    }
}
