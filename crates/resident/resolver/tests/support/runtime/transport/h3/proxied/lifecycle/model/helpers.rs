use super::*;

#[derive(Clone, Copy, Debug)]
pub(super) struct ProxiedDoh3CleanupProfile {
    pub(super) drain_grace: std::time::Duration,
}

impl ProxiedDoh3CleanupProfile {
    pub(super) const CURRENT: Self = Self {
        drain_grace: RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE,
    };
}

impl ProxiedDoh3CleanupDeadline {
    pub fn from_profile() -> Self {
        Self(time::Instant::now() + ProxiedDoh3CleanupProfile::CURRENT.drain_grace)
    }

    pub fn from_timeout(timeout: std::time::Duration) -> Self {
        Self(time::Instant::now() + timeout)
    }
}
