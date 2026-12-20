use super::*;

impl VlessMuxOwnerResourceProfile {
    pub const fn with_limits_for_test(
        mut self,
        owner_limit: usize,
        physical_connections_per_owner: usize,
        logical_streams_per_physical: usize,
        cumulative_logical_streams_per_physical: usize,
        idle_timeout: Duration,
    ) -> Self {
        self.owner_limit = owner_limit;
        self.physical_connections_per_owner = physical_connections_per_owner;
        self.logical_streams_per_physical = logical_streams_per_physical;
        self.cumulative_logical_streams_per_physical = cumulative_logical_streams_per_physical;
        self.idle_timeout = idle_timeout;
        self
    }
}

impl MeekTransportResourceProfile {
    pub fn with_transport_limits_for_test(
        mut self,
        owner_limit: usize,
        physical_connection_limit: usize,
        idle_connection_limit: usize,
        idle_connection_timeout: Duration,
    ) -> Self {
        self.owner_limit = owner_limit.max(1);
        self.physical_connection_limit = physical_connection_limit.max(self.owner_limit);
        self.idle_connection_limit = idle_connection_limit;
        self.idle_connection_timeout = idle_connection_timeout;
        self
    }
}

impl H2CarrierOwnerResourceProfile {
    pub const fn with_owner_limit(mut self, owner_limit: usize) -> Self {
        self.owner_limit = owner_limit;
        self
    }
}

impl AnyTlsOwnerResourceProfile {
    pub fn with_idle_policy_for_test(
        mut self,
        idle_session_timeout: Duration,
        idle_probe_threshold: Duration,
        idle_probe_timeout: Duration,
    ) -> Self {
        self.idle_session_timeout = idle_session_timeout;
        self.idle_probe_threshold = idle_probe_threshold;
        self.idle_probe_timeout = idle_probe_timeout;
        self
    }
}
