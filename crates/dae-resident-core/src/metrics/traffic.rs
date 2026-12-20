use super::*;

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

impl ResidentDataplaneMetrics {
    fn udp_work_word(&self, stage: ResidentUdpWorkStage) -> (&AtomicU64, u32) {
        match stage {
            ResidentUdpWorkStage::Dispatch => (&self.udp_dispatch_session_current, 0),
            ResidentUdpWorkStage::Session => (&self.udp_dispatch_session_current, 32),
            ResidentUdpWorkStage::Reply => (&self.udp_reply_processing_current, 0),
            ResidentUdpWorkStage::Processing => (&self.udp_reply_processing_current, 32),
        }
    }

    pub(super) fn udp_work_count(&self, stage: ResidentUdpWorkStage) -> u64 {
        let (word, shift) = self.udp_work_word(stage);
        (word.load(Ordering::Relaxed) >> shift) & u64::from(u32::MAX)
    }

    pub fn traffic_counters(&self) -> ResidentTrafficCounters {
        ResidentTrafficCounters {
            upload_total: self.upload_total.load(Ordering::Relaxed),
            download_total: self.download_total.load(Ordering::Relaxed),
            packet_total: self
                .udp_ingress_packets
                .load(Ordering::Relaxed)
                .saturating_add(self.udp_response_packets.load(Ordering::Relaxed)),
            request_total: self
                .tcp_admission_accepted_total
                .load(Ordering::Relaxed)
                .saturating_add(self.dns_fast_path_completed.load(Ordering::Relaxed)),
            queue_depth: self
                .dns_udp_pending_current
                .load(Ordering::Relaxed)
                .saturating_add(self.proxy_dns_udp_queued_current.load(Ordering::Relaxed))
                .saturating_add(self.proxy_dns_udp_pending_current.load(Ordering::Relaxed))
                .saturating_add(self.udp_work_count(ResidentUdpWorkStage::Dispatch))
                .saturating_add(self.udp_work_count(ResidentUdpWorkStage::Session))
                .saturating_add(self.udp_work_count(ResidentUdpWorkStage::Reply)),
            inflight_work: self
                .tcp_admission_active
                .load(Ordering::Relaxed)
                .saturating_add(self.dns_fast_path_active.load(Ordering::Relaxed))
                .saturating_add(self.health_rounds_active.load(Ordering::Relaxed))
                .saturating_add(self.udp_work_count(ResidentUdpWorkStage::Processing)),
            udp_inflight_work: self.udp_work_count(ResidentUdpWorkStage::Processing),
            active_tcp_connections: self.active_tcp_connections.load(Ordering::Relaxed),
            active_udp_sessions: self.active_udp_sessions.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResidentUdpWorkStage {
    Dispatch,
    Session,
    Reply,
    Processing,
}

/// Follows ownership through queues, failures, and cancellation. Creating the
/// guard before enqueue prevents a fast receiver from decrementing first.
pub struct ResidentUdpWorkGuard {
    metrics: Arc<ResidentDataplaneMetrics>,
    stage: ResidentUdpWorkStage,
}

impl ResidentUdpWorkGuard {
    pub fn new(metrics: Arc<ResidentDataplaneMetrics>, stage: ResidentUdpWorkStage) -> Self {
        let guard = Self { metrics, stage };
        let (word, shift) = guard.metrics.udp_work_word(stage);
        word.fetch_add(1_u64 << shift, Ordering::Relaxed);
        guard
    }

    pub fn transition(&mut self, stage: ResidentUdpWorkStage) {
        if self.stage == stage {
            return;
        }
        let (previous, old_shift) = self.metrics.udp_work_word(self.stage);
        let (next, new_shift) = self.metrics.udp_work_word(stage);
        if std::ptr::eq(previous, next) {
            // Move between lanes in one RMW, preserving a sampled queue total.
            next.fetch_add(
                (1_u64 << new_shift).wrapping_sub(1_u64 << old_shift),
                Ordering::Relaxed,
            );
        } else {
            next.fetch_add(1_u64 << new_shift, Ordering::Relaxed);
            previous.fetch_sub(1_u64 << old_shift, Ordering::Relaxed);
        }
        self.stage = stage;
    }
}

impl Drop for ResidentUdpWorkGuard {
    fn drop(&mut self) {
        let (word, shift) = self.metrics.udp_work_word(self.stage);
        word.fetch_sub(1_u64 << shift, Ordering::Relaxed);
    }
}

#[cfg(test)]
#[path = "../../tests/unit/metrics/traffic/tests.rs"]
mod tests;
