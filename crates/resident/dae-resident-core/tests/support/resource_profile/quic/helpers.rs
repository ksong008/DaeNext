use super::*;

impl QuicCandidateRaceResourceProfile {
    pub const fn for_test(max_in_flight: usize, stagger: Duration) -> Self {
        Self {
            max_in_flight,
            stagger,
        }
    }
}

impl JuicityOwnerResourceProfile {
    pub const fn with_owner_limit(mut self, owner_limit: usize) -> Self {
        self.owner_limit = owner_limit;
        self
    }

    pub const fn with_pool_shape(
        mut self,
        connections_per_pool: usize,
        logical_streams_per_connection: usize,
        reserved_streams_per_connection: usize,
    ) -> Self {
        self.connections_per_pool = connections_per_pool;
        self.logical_streams_per_connection = logical_streams_per_connection;
        self.reserved_streams_per_connection = reserved_streams_per_connection;
        self
    }
}

impl TuicOwnerResourceProfile {
    pub const fn with_owner_limit(mut self, owner_limit: usize) -> Self {
        self.owner_limit = owner_limit;
        self
    }
}

impl Hysteria2OwnerResourceProfile {
    pub fn with_udp_session_limits_for_test(session_limit: usize, queue_depth: usize) -> Self {
        let mut resources = Self::from_runtime_profile(ResidentRuntimeProfile::LowMemory);
        resources.udp_session_limit = Some(session_limit.max(1));
        resources.udp_session_soft_watermark = session_limit.max(1);
        resources.udp_session_queue_depth = queue_depth;
        resources.udp_session_queue_bytes = 4_096;
        resources.udp_owner_queue_bytes = 4_096;
        resources.udp_session_quarantine_limit = session_limit.saturating_mul(2).max(1);
        resources.udp_session_quarantine_ttl = Duration::from_secs(10);
        resources
    }
}
