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
mod tests {
    use super::*;

    #[test]
    fn simultaneous_direct_and_proxy_starts_share_sampled_memory_even_with_a_fixed_count() {
        let admission = ResidentUdpSessionAdmission::new(Some(308));
        let direct = UDP_DIRECT_SESSION_RESERVATION_BYTES as u64;
        let proxy = UDP_SESSION_RESERVATION_BYTES as u64;
        admission.refresh_sample(Some(1), true, Some((0, direct + proxy)), Some(false));
        std::thread::scope(|scope| {
            let first = scope.spawn(|| admission.try_acquire_proxy().unwrap());
            let second = scope.spawn(|| admission.try_acquire().unwrap());
            drop((first.join().unwrap(), second.join().unwrap()));
        });
        assert_eq!(admission.current(), 0);
        assert!(admission.try_acquire().is_err());
        let sampled = admission.admitted_bytes();
        admission.refresh_sample(Some(1), true, Some((sampled, direct + proxy)), Some(false));
        assert!(admission.try_acquire().is_err());
        admission.refresh_sample(Some(1), true, Some((sampled, direct + proxy)), Some(false));
        assert!(admission.try_acquire_proxy().is_ok());
    }

    #[test]
    fn ancestor_pause_survives_failed_samples_and_preserves_existing_permits() {
        let admission = ResidentUdpSessionAdmission::new(Some(308));
        let existing = admission.try_acquire_proxy().unwrap();
        admission.set_memory_pressure(false);
        admission.refresh_sample(
            Some(0),
            true,
            Some((admission.admitted_bytes(), 0)),
            Some(true),
        );
        assert!(admission.try_acquire().is_err());
        admission.refresh_sample(None, false, None, None);
        assert!(admission.memory_pressured());
        assert_eq!(existing.current(), 1);
        admission.refresh_sample(
            Some(8),
            true,
            Some((admission.admitted_bytes(), 512 * 1024)),
            Some(false),
        );
        assert!(admission.try_acquire().is_ok());
    }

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
