#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Ss2022UdpReplayMetricsSnapshot {
    pub active_windows: usize,
    pub quarantined_sessions: usize,
    pub retained_sessions: usize,
    pub estimated_bytes: usize,
    pub high_water_retained_sessions: usize,
    pub high_water_estimated_bytes: usize,
    pub replay_rejections: u64,
    pub lru_evictions: u64,
    pub ttl_expirations: u64,
    pub saturation_rejections: u64,
}

/// A point-in-time sample. Atomic collection belongs to the running dataplane.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResidentTrafficCounters {
    pub upload_total: u64,
    pub download_total: u64,
    pub packet_total: u64,
    pub request_total: u64,
    pub queue_depth: u64,
    pub inflight_work: u64,
    pub udp_inflight_work: u64,
    pub active_tcp_connections: u64,
    pub active_udp_sessions: u64,
}
