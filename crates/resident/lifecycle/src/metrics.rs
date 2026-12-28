use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use core_types::Ss2022UdpReplayMetricsSnapshot;
use serde_json::{Value, json};

#[path = "metrics/proxied_doh3.rs"]
mod proxied_doh3;
#[path = "metrics/traffic.rs"]
mod traffic;

pub use self::proxied_doh3::ProxiedDoh3CleanupMetricObservation;
use self::proxied_doh3::ProxiedDoh3CleanupMetrics;
pub use self::traffic::{ResidentTrafficCounters, ResidentUdpWorkGuard, ResidentUdpWorkStage};

mod cold;
mod hot;
mod snapshot;
mod udp;

#[derive(Debug, Default)]
pub struct ResidentDataplaneMetrics {
    hot: hot::HotCounters,
    udp_cold: cold::ColdCounters,
    active_tcp_connections: AtomicU64,
    tcp_admission_active: AtomicU64,
    tcp_admission_maximum_active: AtomicU64,
    tcp_admission_accepted_total: AtomicU64,
    tcp_admission_wait_cycles: AtomicU64,
    health_rounds_active: AtomicU64,
    health_rounds_maximum_active: AtomicU64,
    health_rounds_started_total: AtomicU64,
    health_rounds_completed_total: AtomicU64,
    health_rounds_cancelled_total: AtomicU64,
    health_resuscitation_queued: AtomicU64,
    health_resuscitation_queue_full: AtomicU64,
    health_resuscitation_disconnected: AtomicU64,
    active_udp_sessions: AtomicU64,
    udp_session_dispatch_queue_full: AtomicU64,
    udp_session_created: AtomicU64,
    udp_session_admission_rejected: AtomicU64,
    udp_session_queue_full: AtomicU64,
    udp_session_stale_recreated: AtomicU64,
    udp_session_actor_panicked: AtomicU64,
    udp_session_cleanup_notification_failed: AtomicU64,
    udp_session_shutdown_deadline_hits: AtomicU64,
    udp_generation_pin_unavailable: AtomicU64,
    udp_ingress_packets: AtomicU64,
    // Two 32-bit lanes per word. Profile-bounded queues cannot approach 2^32.
    udp_dispatch_session_current: AtomicU64,
    udp_reply_processing_current: AtomicU64,
    udp_ingress_drain_batches: AtomicU64,
    udp_ingress_drain_budget_hits: AtomicU64,
    udp_ingress_syscalls: AtomicU64,
    udp_ingress_datagrams: AtomicU64,
    udp_ingress_syscall_batches: AtomicU64,
    udp_ingress_batch_datagrams_total: AtomicU64,
    udp_ingress_batch_max: AtomicU64,
    udp_ingress_would_block: AtomicU64,
    udp_ingress_truncated: AtomicU64,
    udp_ingress_control_truncated: AtomicU64,
    udp_ingress_invalid: AtomicU64,
    udp_sniff_capacity_fallback: AtomicU64,
    udp_sniff_capacity_rejected: AtomicU64,
    udp_sniff_timeout_fallback: AtomicU64,
    udp_sniff_timeout_rejected: AtomicU64,
    udp_sniff_resource_budget_fallback: AtomicU64,
    udp_sniff_resource_budget_rejected: AtomicU64,
    dns_fast_path_active: AtomicU64,
    dns_fast_path_maximum_active: AtomicU64,
    dns_fast_path_queued: AtomicU64,
    dns_fast_path_queue_full: AtomicU64,
    dns_fast_path_completed: AtomicU64,
    dns_fast_path_failed: AtomicU64,
    dns_fast_path_cancelled: AtomicU64,
    dns_udp_actors_opened: AtomicU64,
    dns_udp_actors_closed: AtomicU64,
    dns_udp_actor_fatal_exits: AtomicU64,
    dns_udp_forwarder_recreated: AtomicU64,
    dns_udp_queue_wait_timeouts: AtomicU64,
    dns_udp_pending_current: AtomicU64,
    dns_udp_pending_maximum: AtomicU64,
    dns_udp_pending_rejected: AtomicU64,
    dns_udp_id_exhausted: AtomicU64,
    dns_udp_retries: AtomicU64,
    dns_udp_shutdown_requests_failed: AtomicU64,
    dns_udp_send_syscalls: AtomicU64,
    dns_udp_send_datagrams: AtomicU64,
    dns_udp_send_batches: AtomicU64,
    dns_udp_send_batch_datagrams_total: AtomicU64,
    dns_udp_send_batch_max: AtomicU64,
    dns_udp_recv_syscalls: AtomicU64,
    dns_udp_recv_datagrams: AtomicU64,
    proxy_dns_udp_executors_opened: AtomicU64,
    proxy_dns_udp_executors_reused: AtomicU64,
    proxy_dns_udp_executors_reset: AtomicU64,
    proxy_dns_health_forwarders_current: AtomicU64,
    proxy_dns_health_leases_current: AtomicU64,
    proxy_dns_udp_queued_current: AtomicU64,
    proxy_dns_udp_queued_bytes_current: AtomicU64,
    proxy_dns_udp_pending_current: AtomicU64,
    proxy_dns_udp_pending_bytes_current: AtomicU64,
    proxy_dns_udp_pending_metadata_bytes_current: AtomicU64,
    proxy_dns_udp_pending_metadata_bytes_maximum: AtomicU64,
    proxy_dns_udp_response_bytes_current: AtomicU64,
    proxy_dns_udp_response_bytes_maximum: AtomicU64,
    proxy_dns_udp_abandoned: AtomicU64,
    proxy_dns_udp_abandoned_bytes: AtomicU64,
    proxy_dns_udp_expired: AtomicU64,
    proxy_dns_udp_expired_bytes: AtomicU64,
    dns_transport_owners_current: AtomicU64,
    dns_transport_owners_maximum: AtomicU64,
    dns_transport_owners_evicted_current: AtomicU64,
    dns_transport_owners_evicted_maximum: AtomicU64,
    dns_transport_owner_bytes_current: AtomicU64,
    dns_transport_owner_bytes_maximum: AtomicU64,
    proxied_doh3_cleanup: ProxiedDoh3CleanupMetrics,
    udp_proxy_upload_completed: AtomicU64,
    udp_response_compatibility_unverified: AtomicU64,
    udp_response_dropped: AtomicU64,
    udp_session_queued_dropped: AtomicU64,
    udp_generation_snapshot_reselected: AtomicU64,
    udp_generation_admission_rejected: AtomicU64,
    udp_session_queued_dropped_bytes: AtomicU64,
    udp_response_dropped_bytes: AtomicU64,
    ss2022_replay_active_windows_current: AtomicU64,
    ss2022_replay_quarantined_sessions_current: AtomicU64,
    ss2022_replay_retained_sessions_current: AtomicU64,
    ss2022_replay_retained_sessions_maximum: AtomicU64,
    ss2022_replay_estimated_bytes_current: AtomicU64,
    ss2022_replay_estimated_bytes_maximum: AtomicU64,
    ss2022_replay_rejections: AtomicU64,
    ss2022_replay_lru_evictions: AtomicU64,
    ss2022_replay_ttl_expirations: AtomicU64,
    ss2022_replay_saturation_rejections: AtomicU64,
    udp_reply_queued: AtomicU64,
    udp_reply_queue_full: AtomicU64,
    udp_reply_syscalls: AtomicU64,
    udp_reply_batches: AtomicU64,
    udp_reply_batch_datagrams_total: AtomicU64,
    udp_reply_batch_max: AtomicU64,
    udp_reply_partial_failures: AtomicU64,
    udp_reply_send_would_block: AtomicU64,
    udp_reply_socket_recreated: AtomicU64,
    udp_reply_socket_idle_evicted: AtomicU64,
    udp_reply_failed: AtomicU64,
}

pub struct UdpIngressMetricObservation {
    pub packets: usize,
    pub truncated: usize,
    pub control_truncated: usize,
    pub invalid: usize,
    pub budget_hit: bool,
    pub syscalls: usize,
    pub syscall_batches: usize,
    pub batch_datagrams: usize,
    pub batch_max: usize,
    pub would_block: usize,
}

fn subtract_metric(metric: &AtomicU64, value: u64) {
    let updated = metric.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        current.checked_sub(value)
    });
    debug_assert!(updated.is_ok(), "resident dataplane metric underflow");
}

impl ResidentDataplaneMetrics {
    pub fn observe_ss2022_replay(
        &self,
        previous: Ss2022UdpReplayMetricsSnapshot,
        current: Ss2022UdpReplayMetricsSnapshot,
    ) {
        adjust_current_metric(
            &self.ss2022_replay_active_windows_current,
            previous.active_windows,
            current.active_windows,
        );
        adjust_current_metric(
            &self.ss2022_replay_quarantined_sessions_current,
            previous.quarantined_sessions,
            current.quarantined_sessions,
        );
        let retained = adjust_current_metric(
            &self.ss2022_replay_retained_sessions_current,
            previous.retained_sessions,
            current.retained_sessions,
        );
        self.ss2022_replay_retained_sessions_maximum
            .fetch_max(retained, Ordering::Relaxed);
        let bytes = adjust_current_metric(
            &self.ss2022_replay_estimated_bytes_current,
            previous.estimated_bytes,
            current.estimated_bytes,
        );
        self.ss2022_replay_estimated_bytes_maximum
            .fetch_max(bytes, Ordering::Relaxed);
        self.ss2022_replay_rejections.fetch_add(
            current
                .replay_rejections
                .saturating_sub(previous.replay_rejections),
            Ordering::Relaxed,
        );
        self.ss2022_replay_lru_evictions.fetch_add(
            current.lru_evictions.saturating_sub(previous.lru_evictions),
            Ordering::Relaxed,
        );
        self.ss2022_replay_ttl_expirations.fetch_add(
            current
                .ttl_expirations
                .saturating_sub(previous.ttl_expirations),
            Ordering::Relaxed,
        );
        self.ss2022_replay_saturation_rejections.fetch_add(
            current
                .saturation_rejections
                .saturating_sub(previous.saturation_rejections),
            Ordering::Relaxed,
        );
    }

    pub fn dns_transport_owner_opened(&self, charged_bytes: usize) {
        let current = self
            .dns_transport_owners_current
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        self.dns_transport_owners_maximum
            .fetch_max(current, Ordering::Relaxed);
        let bytes = charged_bytes as u64;
        let current_bytes = self
            .dns_transport_owner_bytes_current
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes);
        self.dns_transport_owner_bytes_maximum
            .fetch_max(current_bytes, Ordering::Relaxed);
    }

    pub fn dns_transport_owner_evicted(&self) {
        let current = self
            .dns_transport_owners_evicted_current
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        self.dns_transport_owners_evicted_maximum
            .fetch_max(current, Ordering::Relaxed);
    }

    pub fn dns_transport_owner_released(&self, charged_bytes: usize, evicted: bool) {
        subtract_metric(&self.dns_transport_owners_current, 1);
        subtract_metric(
            &self.dns_transport_owner_bytes_current,
            charged_bytes as u64,
        );
        if evicted {
            subtract_metric(&self.dns_transport_owners_evicted_current, 1);
        }
    }

    pub fn tcp_opened(&self) {
        self.active_tcp_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn tcp_closed(&self) {
        self.active_tcp_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn tcp_admitted(&self) {
        let active = self
            .tcp_admission_active
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        self.tcp_admission_maximum_active
            .fetch_max(active, Ordering::Relaxed);
        self.tcp_admission_accepted_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn tcp_admission_released(&self) {
        let _ =
            self.tcp_admission_active
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                    Some(active.saturating_sub(1))
                });
    }

    pub fn tcp_admission_waited(&self) {
        self.tcp_admission_wait_cycles
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn health_round_started(&self) {
        let active = self
            .health_rounds_active
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        self.health_rounds_maximum_active
            .fetch_max(active, Ordering::Relaxed);
        self.health_rounds_started_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn health_round_finished(&self, cancelled: bool) {
        let _ =
            self.health_rounds_active
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                    Some(active.saturating_sub(1))
                });
        if cancelled {
            self.health_rounds_cancelled_total
                .fetch_add(1, Ordering::Relaxed);
        } else {
            self.health_rounds_completed_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn health_resuscitation_queued(&self) {
        self.health_resuscitation_queued
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn health_resuscitation_queue_full(&self) {
        self.health_resuscitation_queue_full
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn health_resuscitation_disconnected(&self) {
        self.health_resuscitation_disconnected
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_opened(&self) {
        self.active_udp_sessions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_sniff_capacity_fallback(&self) {
        self.udp_sniff_capacity_fallback
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_sniff_timed_out(&self, requires_sni: bool) {
        let counter = if requires_sni {
            &self.udp_sniff_timeout_rejected
        } else {
            &self.udp_sniff_timeout_fallback
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_sniff_capacity_rejected(&self) {
        self.udp_sniff_capacity_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_sniff_resource_budget_exhausted(&self, requires_sni: bool) {
        let counter = if requires_sni {
            &self.udp_sniff_resource_budget_rejected
        } else {
            &self.udp_sniff_resource_budget_fallback
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_session_dispatch_queued(&self) {
        self.hot
            .local()
            .udp_session_dispatch_queued
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_session_dispatch_queue_full(&self) {
        self.udp_session_dispatch_queue_full
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_session_created(&self) {
        self.udp_session_created.fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_session_reused(&self) {
        self.hot
            .local()
            .udp_session_reused
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_session_admission_rejected(&self) {
        self.udp_session_admission_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_session_queue_full(&self) {
        self.udp_session_queue_full.fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_session_stale_recreated(&self) {
        self.udp_session_stale_recreated
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_session_actor_panicked(&self) {
        self.udp_session_actor_panicked
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_session_cleanup_notification_failed(&self) {
        self.udp_session_cleanup_notification_failed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_session_shutdown_deadline_hit(&self) {
        self.udp_session_shutdown_deadline_hits
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_generation_pin_unavailable(&self) {
        self.udp_generation_pin_unavailable
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_closed(&self) {
        self.active_udp_sessions.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn add_upload(&self, bytes: usize) {
        self.hot
            .local()
            .upload_total
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn add_download(&self, bytes: usize) {
        self.hot
            .local()
            .download_total
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn udp_generation_snapshot_reselected(&self) {
        self.udp_generation_snapshot_reselected
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_generation_admission_rejected(&self) {
        self.udp_generation_admission_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_session_queued_dropped(&self, bytes: usize) {
        self.udp_session_queued_dropped
            .fetch_add(1, Ordering::Relaxed);
        self.udp_session_queued_dropped_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn udp_response_dropped(&self, bytes: usize) {
        self.udp_response_dropped.fetch_add(1, Ordering::Relaxed);
        self.udp_response_dropped_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn dns_fast_path_queued(&self) {
        self.dns_fast_path_queued.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_fast_path_queue_full(&self) {
        self.dns_fast_path_queue_full
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_fast_path_started(&self) {
        let active = self
            .dns_fast_path_active
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        self.dns_fast_path_maximum_active
            .fetch_max(active, Ordering::Relaxed);
    }

    pub fn dns_fast_path_finished(&self, failed: bool) {
        self.dns_fast_path_released();
        if failed {
            self.dns_fast_path_failed.fetch_add(1, Ordering::Relaxed);
        }
        self.dns_fast_path_completed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_fast_path_rejected(&self) {
        self.dns_fast_path_queue_full();
        self.dns_fast_path_failed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_reply_queue_full(&self) {
        self.udp_reply_queue_full.fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_response_received(&self) {
        self.hot
            .local()
            .udp_response_packets
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_reply_sent(&self) {
        self.hot
            .local()
            .udp_reply_sent
            .fetch_add(1, Ordering::Relaxed);
        self.hot
            .local()
            .udp_reply_datagrams
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_reply_sent_count(&self, count: usize) {
        self.hot
            .local()
            .udp_reply_sent
            .fetch_add(count as u64, Ordering::Relaxed);
        self.hot
            .local()
            .udp_reply_datagrams
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    pub fn udp_reply_send_syscall(&self, batch_size: usize) {
        self.udp_reply_syscalls.fetch_add(1, Ordering::Relaxed);
        if batch_size > 1 {
            self.udp_reply_batches.fetch_add(1, Ordering::Relaxed);
            self.udp_reply_batch_datagrams_total
                .fetch_add(batch_size as u64, Ordering::Relaxed);
            self.udp_reply_batch_max
                .fetch_max(batch_size as u64, Ordering::Relaxed);
        }
    }

    pub fn udp_reply_partial_failure(&self) {
        self.udp_reply_partial_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_reply_send_would_block(&self) {
        self.udp_reply_send_would_block
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_fast_path_cancelled(&self) {
        self.dns_fast_path_released();
        self.dns_fast_path_failed.fetch_add(1, Ordering::Relaxed);
        self.dns_fast_path_cancelled.fetch_add(1, Ordering::Relaxed);
    }

    fn dns_fast_path_released(&self) {
        let _ =
            self.dns_fast_path_active
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |active| {
                    Some(active.saturating_sub(1))
                });
    }

    pub fn udp_reply_socket_recreated(&self) {
        self.udp_reply_socket_recreated
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_reply_socket_idle_evicted(&self, count: usize) {
        self.udp_reply_socket_idle_evicted
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    pub fn udp_reply_failed(&self) {
        self.udp_reply_failed.fetch_add(1, Ordering::Relaxed);
    }
}

fn adjust_current_metric(metric: &AtomicU64, previous: usize, current: usize) -> u64 {
    if current >= previous {
        let increase = current.saturating_sub(previous) as u64;
        metric
            .fetch_add(increase, Ordering::Relaxed)
            .saturating_add(increase)
    } else {
        let decrease = previous.saturating_sub(current) as u64;
        let prior = metric
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |aggregate| {
                aggregate.checked_sub(decrease)
            })
            .expect("SS2022 replay current metric cannot underflow");
        prior - decrease
    }
}

pub struct ResidentTcpConnectionGuard {
    metrics: Arc<ResidentDataplaneMetrics>,
}

pub struct ResidentUdpActivityGuard {
    metrics: Arc<ResidentDataplaneMetrics>,
}

impl ResidentUdpActivityGuard {
    pub fn new(metrics: Arc<ResidentDataplaneMetrics>) -> Self {
        metrics.udp_opened();
        Self { metrics }
    }
}

impl Drop for ResidentUdpActivityGuard {
    fn drop(&mut self) {
        self.metrics.udp_closed();
    }
}

impl ResidentTcpConnectionGuard {
    pub fn new(metrics: Arc<ResidentDataplaneMetrics>) -> Self {
        metrics.tcp_opened();
        Self { metrics }
    }
}

impl Drop for ResidentTcpConnectionGuard {
    fn drop(&mut self) {
        self.metrics.tcp_closed();
    }
}

#[cfg(test)]
#[path = "../tests/unit/metrics.rs"]
mod tests;
