use super::*;

impl ResidentDataplaneMetrics {
    pub fn record_udp_ingress_batch(&self, observation: UdpIngressMetricObservation) {
        let UdpIngressMetricObservation {
            packets,
            truncated,
            control_truncated,
            invalid,
            budget_hit,
            syscalls,
            syscall_batches,
            batch_datagrams,
            batch_max,
            would_block,
        } = observation;
        self.udp_ingress_packets
            .fetch_add(packets as u64, Ordering::Relaxed);
        self.udp_ingress_truncated
            .fetch_add(truncated as u64, Ordering::Relaxed);
        self.udp_ingress_control_truncated
            .fetch_add(control_truncated as u64, Ordering::Relaxed);
        self.udp_ingress_invalid
            .fetch_add(invalid as u64, Ordering::Relaxed);
        self.udp_ingress_datagrams.fetch_add(
            packets
                .saturating_add(truncated)
                .saturating_add(control_truncated)
                .saturating_add(invalid) as u64,
            Ordering::Relaxed,
        );
        self.udp_ingress_syscalls
            .fetch_add(syscalls as u64, Ordering::Relaxed);
        self.udp_ingress_syscall_batches
            .fetch_add(syscall_batches as u64, Ordering::Relaxed);
        self.udp_ingress_batch_datagrams_total
            .fetch_add(batch_datagrams as u64, Ordering::Relaxed);
        self.udp_ingress_batch_max
            .fetch_max(batch_max as u64, Ordering::Relaxed);
        self.udp_ingress_would_block
            .fetch_add(would_block as u64, Ordering::Relaxed);
        self.udp_ingress_drain_batches
            .fetch_add(1, Ordering::Relaxed);
        if budget_hit {
            self.udp_ingress_drain_budget_hits
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn udp_reply_queued(&self) {
        self.udp_reply_queued.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_udp_actor_opened(&self) {
        self.dns_udp_actors_opened.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_udp_actor_closed(&self, fatal: bool) {
        self.dns_udp_actors_closed.fetch_add(1, Ordering::Relaxed);
        if fatal {
            self.dns_udp_actor_fatal_exits
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn dns_udp_forwarder_recreated(&self) {
        self.dns_udp_forwarder_recreated
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_udp_queue_wait_timeout(&self) {
        self.dns_udp_queue_wait_timeouts
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_udp_pending_added(&self) {
        let current = self
            .dns_udp_pending_current
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        self.dns_udp_pending_maximum
            .fetch_max(current, Ordering::Relaxed);
    }

    pub fn dns_udp_pending_removed(&self, count: usize) {
        let count = count as u64;
        let _ = self.dns_udp_pending_current.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |current| Some(current.saturating_sub(count)),
        );
    }

    pub fn dns_udp_pending_rejected(&self) {
        self.dns_udp_pending_rejected
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_udp_id_exhausted(&self) {
        self.dns_udp_id_exhausted.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_udp_retry(&self) {
        self.dns_udp_retries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_udp_shutdown_failed_requests(&self, count: usize) {
        self.dns_udp_shutdown_requests_failed
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    pub fn dns_udp_send_syscall(&self, batch_size: usize) {
        self.dns_udp_send_syscalls.fetch_add(1, Ordering::Relaxed);
        if batch_size > 1 {
            self.dns_udp_send_batches.fetch_add(1, Ordering::Relaxed);
            self.dns_udp_send_batch_datagrams_total
                .fetch_add(batch_size as u64, Ordering::Relaxed);
            self.dns_udp_send_batch_max
                .fetch_max(batch_size as u64, Ordering::Relaxed);
        }
    }

    pub fn dns_udp_datagrams_sent(&self, count: usize) {
        self.dns_udp_send_datagrams
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    pub fn dns_udp_recv_syscall(&self) {
        self.dns_udp_recv_syscalls.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dns_udp_datagram_received(&self) {
        self.dns_udp_recv_datagrams.fetch_add(1, Ordering::Relaxed);
    }

    pub fn proxy_dns_udp_executor_opened(&self) {
        self.proxy_dns_udp_executors_opened
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn proxy_dns_udp_executor_reused(&self) {
        self.proxy_dns_udp_executors_reused
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn proxy_dns_udp_executor_reset(&self) {
        self.proxy_dns_udp_executors_reset
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn proxy_dns_health_forwarder_opened(&self) {
        self.proxy_dns_health_forwarders_current
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn proxy_dns_health_forwarder_closed(&self) {
        subtract_metric(&self.proxy_dns_health_forwarders_current, 1);
    }

    pub fn proxy_dns_health_lease_acquired(&self) {
        self.proxy_dns_health_leases_current
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn proxy_dns_health_lease_released(&self) {
        subtract_metric(&self.proxy_dns_health_leases_current, 1);
    }

    pub fn proxy_dns_udp_queued_added(&self, bytes: usize) {
        self.proxy_dns_udp_queued_current
            .fetch_add(1, Ordering::Relaxed);
        self.proxy_dns_udp_queued_bytes_current
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn proxy_dns_udp_queued_removed(&self, bytes: usize) {
        subtract_metric(&self.proxy_dns_udp_queued_current, 1);
        subtract_metric(&self.proxy_dns_udp_queued_bytes_current, bytes as u64);
    }

    pub fn proxy_dns_udp_pending_added(&self, bytes: usize) {
        self.proxy_dns_udp_pending_current
            .fetch_add(1, Ordering::Relaxed);
        self.proxy_dns_udp_pending_bytes_current
            .fetch_add(bytes as u64, Ordering::Relaxed);
        self.dns_udp_pending_added();
    }

    pub fn proxy_dns_udp_pending_removed(&self, bytes: usize) {
        subtract_metric(&self.proxy_dns_udp_pending_current, 1);
        subtract_metric(&self.proxy_dns_udp_pending_bytes_current, bytes as u64);
        self.dns_udp_pending_removed(1);
    }

    pub fn proxy_dns_udp_pending_metadata_added(&self, bytes: usize) {
        let bytes = bytes as u64;
        let current = self
            .proxy_dns_udp_pending_metadata_bytes_current
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes);
        self.proxy_dns_udp_pending_metadata_bytes_maximum
            .fetch_max(current, Ordering::Relaxed);
    }

    pub fn proxy_dns_udp_pending_metadata_removed(&self, bytes: usize) {
        subtract_metric(
            &self.proxy_dns_udp_pending_metadata_bytes_current,
            bytes as u64,
        );
    }

    pub fn proxy_dns_udp_response_added(&self, bytes: usize) {
        let bytes = bytes as u64;
        let current = self
            .proxy_dns_udp_response_bytes_current
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes);
        self.proxy_dns_udp_response_bytes_maximum
            .fetch_max(current, Ordering::Relaxed);
    }

    pub fn proxy_dns_udp_response_removed(&self, bytes: usize) {
        subtract_metric(&self.proxy_dns_udp_response_bytes_current, bytes as u64);
    }

    pub fn proxy_dns_udp_abandoned(&self, bytes: usize) {
        self.proxy_dns_udp_abandoned.fetch_add(1, Ordering::Relaxed);
        self.proxy_dns_udp_abandoned_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn proxy_dns_udp_expired(&self, bytes: usize) {
        self.proxy_dns_udp_expired.fetch_add(1, Ordering::Relaxed);
        self.proxy_dns_udp_expired_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub fn udp_proxy_upload_completed(&self) {
        self.udp_proxy_upload_completed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_response_validated(&self) {
        self.hot
            .local()
            .udp_response_validated
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn udp_response_compatibility_unverified(&self) {
        self.udp_response_compatibility_unverified
            .fetch_add(1, Ordering::Relaxed);
    }
}
