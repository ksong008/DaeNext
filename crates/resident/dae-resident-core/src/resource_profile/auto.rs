use super::*;
use std::io;
use std::sync::OnceLock;

#[path = "auto/cgroup.rs"]
mod cgroup;
use self::cgroup::*;
#[path = "auto/host.rs"]
mod host;
use self::host::*;

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub enum TcpAdmissionMemoryPressure {
    Clear,
    #[default]
    Hold,
    Pause,
}

impl TcpAdmissionMemoryPressure {
    fn from_available(available: u64, capacity: u64) -> Self {
        let pause_at = (capacity / 5).min(GIBIBYTE);
        let resume_at = (capacity / 4).min(5 * GIBIBYTE / 4);
        if available <= pause_at {
            Self::Pause
        } else if available >= resume_at {
            Self::Clear
        } else {
            Self::Hold
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResidentMemoryHeadroom {
    pub sampled_at: Option<std::time::Instant>,
    pub host_available_bytes: Option<u64>,
    pub hard_available_bytes: Option<u64>,
    pub soft_available_bytes: Option<u64>,
    pub udp_available_bytes: Option<u64>,
    pub udp_cgroup_pressure: Option<bool>,
    pub tcp_pressure: TcpAdmissionMemoryPressure,
    pub tcp_complete: bool,
}

impl ResidentMemoryHeadroom {
    pub fn sample() -> Self {
        let sampled_at = std::time::Instant::now();
        let mut sample = read_host_memory_headroom()
            .unwrap_or_default()
            .with_cgroup(process_cgroup_memory_path());
        sample.sampled_at = Some(sampled_at);
        sample
    }

    /// Hard limits constrain publication. memory.high signals pressure
    /// for optional growth without imposing a second hard ceiling.
    pub fn hard_headroom(&self) -> Option<u64> {
        self.host_available_bytes
            .into_iter()
            .chain(self.hard_available_bytes)
            .min()
    }

    pub fn suppress_quic_growth(&self) -> bool {
        !self.tcp_complete
            || self.udp_cgroup_pressure == Some(true)
            || self.tcp_pressure == TcpAdmissionMemoryPressure::Pause
    }

    fn with_cgroup(mut self, result: io::Result<MemoryCgroupAvailability>) -> Self {
        self.udp_cgroup_pressure = Some(false);
        match result {
            Ok(MemoryCgroupAvailability::Mounted(group)) => group.sample_headroom(&mut self),
            Ok(MemoryCgroupAvailability::HostOnly) => {}
            // Preserve the existing UDP profile fallback when cgroup files are absent.
            Ok(MemoryCgroupAvailability::UnavailableAtRoot) => self.udp_available_bytes = None,
            Err(_) => self.mark_incomplete(),
        }
        self
    }

    fn mark_incomplete(&mut self) {
        self.udp_available_bytes = None;
        if self.udp_cgroup_pressure != Some(true) {
            self.udp_cgroup_pressure = None;
        }
        self.tcp_complete = false;
        self.tcp_pressure = self.tcp_pressure.max(TcpAdmissionMemoryPressure::Hold);
    }
}
#[cfg(test)]
#[path = "../../tests/unit/resource_profile/auto.rs"]
mod tests;

pub(super) const RESIDENT_RUNTIME_PROFILE_AUTO: &str = "auto";
pub(super) const MEBIBYTE: u64 = 1024 * 1024;
pub(super) const GIBIBYTE: u64 = 1024 * MEBIBYTE;
pub(super) const AUTO_LOW_MEMORY_MAX_BYTES: u64 = 512 * MEBIBYTE;
pub(super) const AUTO_HIGH_PERFORMANCE_LOWER_BOUND_BYTES: u64 = 8 * GIBIBYTE;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct AutomaticProfileDecision {
    profile: ResidentRuntimeProfile,
    source: &'static str,
    capacity_source: Option<&'static str>,
    effective_memory_bytes: Option<u64>,
    host_memory_bytes: Option<u64>,
    cgroup_limit_bytes: Option<u64>,
}

impl AutomaticProfileDecision {
    pub(super) fn into_selection(
        self,
        invalid_value: Option<String>,
    ) -> ResidentRuntimeProfileSelection {
        ResidentRuntimeProfileSelection {
            profile: self.profile,
            source: if invalid_value.is_some() {
                "invalid-env-auto"
            } else {
                self.source
            },
            capacity_source: self.capacity_source,
            effective_memory_bytes: self.effective_memory_bytes,
            host_memory_bytes: self.host_memory_bytes,
            cgroup_limit_bytes: self.cgroup_limit_bytes,
            invalid_value,
        }
    }
}

static AUTOMATIC_PROFILE_DECISION: OnceLock<AutomaticProfileDecision> = OnceLock::new();

pub(super) fn automatic_profile_decision() -> AutomaticProfileDecision {
    AUTOMATIC_PROFILE_DECISION
        .get_or_init(|| {
            let host_memory_bytes = read_host_memory_bytes().ok();
            let cgroup_limit = read_process_cgroup_memory_limit().ok().flatten();
            automatic_profile_decision_for_capacities(host_memory_bytes, cgroup_limit)
        })
        .clone()
}

pub(super) fn automatic_memory_capacity() -> Option<(u64, &'static str)> {
    let decision = automatic_profile_decision();
    decision
        .effective_memory_bytes
        .zip(decision.capacity_source)
}

pub(super) fn automatic_profile_decision_for_capacities(
    host_memory_bytes: Option<u64>,
    cgroup_limit: Option<(u64, &'static str)>,
) -> AutomaticProfileDecision {
    let cgroup_limit_bytes = cgroup_limit.map(|(bytes, _)| bytes);
    let (effective_memory_bytes, capacity_source) = match (host_memory_bytes, cgroup_limit) {
        (Some(host), Some((limit, source))) if limit < host => (Some(limit), Some(source)),
        (Some(host), _) => (Some(host), Some(HOST_MEMORY_CAPACITY_SOURCE)),
        (None, Some((limit, source))) => (Some(limit), Some(source)),
        (None, None) => (None, None),
    };
    let profile = effective_memory_bytes
        .map(profile_for_memory_capacity)
        .unwrap_or(ResidentRuntimeProfile::Balanced);
    AutomaticProfileDecision {
        profile,
        source: if effective_memory_bytes.is_some() {
            "auto"
        } else {
            "auto-fallback"
        },
        capacity_source,
        effective_memory_bytes,
        host_memory_bytes,
        cgroup_limit_bytes,
    }
}

fn profile_for_memory_capacity(memory_bytes: u64) -> ResidentRuntimeProfile {
    if memory_bytes <= AUTO_LOW_MEMORY_MAX_BYTES {
        ResidentRuntimeProfile::LowMemory
    } else if memory_bytes >= AUTO_HIGH_PERFORMANCE_LOWER_BOUND_BYTES {
        ResidentRuntimeProfile::HighPerformance
    } else {
        ResidentRuntimeProfile::Balanced
    }
}
