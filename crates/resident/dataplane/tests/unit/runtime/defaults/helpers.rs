use super::*;

pub(crate) const RESIDENT_TCP_LATENCY_PROBE_TIMEOUT: Duration =
    Duration::from_millis(RESIDENT_TCP_LATENCY_PROBE_TIMEOUT_MS_DEFAULT as u64);
