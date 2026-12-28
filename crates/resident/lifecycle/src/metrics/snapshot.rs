use super::*;

impl ResidentDataplaneMetrics {
    pub fn snapshot(&self) -> Value {
        let traffic = self.traffic_counters();
        let mut snapshot = json!({
            "uploadTotal": traffic.upload_total,
            "downloadTotal": traffic.download_total,
            "activeTcpConnections": traffic.active_tcp_connections,
            "tcpAdmissionActive": self.tcp_admission_active.load(Ordering::Relaxed),
            "tcpAdmissionMaximumActive": self.tcp_admission_maximum_active.load(Ordering::Relaxed),
            "tcpAdmissionAcceptedTotal": self.tcp_admission_accepted_total.load(Ordering::Relaxed),
            "tcpAdmissionWaitCycles": self.tcp_admission_wait_cycles.load(Ordering::Relaxed),
            "healthRoundsActive": self.health_rounds_active.load(Ordering::Relaxed),
            "healthRoundsMaximumActive": self.health_rounds_maximum_active.load(Ordering::Relaxed),
            "healthRoundsStartedTotal": self.health_rounds_started_total.load(Ordering::Relaxed),
            "healthRoundsCompletedTotal": self.health_rounds_completed_total.load(Ordering::Relaxed),
            "healthRoundsCancelledTotal": self.health_rounds_cancelled_total.load(Ordering::Relaxed),
            "healthResuscitationQueued": self.health_resuscitation_queued.load(Ordering::Relaxed),
            "healthResuscitationQueueFull": self.health_resuscitation_queue_full.load(Ordering::Relaxed),
            "healthResuscitationDisconnected": self.health_resuscitation_disconnected.load(Ordering::Relaxed),
            "activeUdpSessions": traffic.active_udp_sessions,
            "udpSessionDispatchQueued": self.hot.sum(|row|&row.udp_session_dispatch_queued),
            "udpSessionDispatchQueueFull": self.udp_session_dispatch_queue_full.load(Ordering::Relaxed),
            "udpSessionCreated": self.udp_session_created.load(Ordering::Relaxed),
            "udpSessionReused": self.hot.sum(|row|&row.udp_session_reused),
            "udpSessionAdmissionRejected": self.udp_session_admission_rejected.load(Ordering::Relaxed),
            "udpSessionQueueFull": self.udp_session_queue_full.load(Ordering::Relaxed),
            "udpSessionStaleRecreated": self.udp_session_stale_recreated.load(Ordering::Relaxed),
            "udpSessionActorPanicked": self.udp_session_actor_panicked.load(Ordering::Relaxed),
            "udpSessionCleanupNotificationFailed": self.udp_session_cleanup_notification_failed.load(Ordering::Relaxed),
            "udpSessionShutdownDeadlineHits": self.udp_session_shutdown_deadline_hits.load(Ordering::Relaxed),
            "udpGenerationPinUnavailable": self.udp_generation_pin_unavailable.load(Ordering::Relaxed),
            "udpIngressPackets": self.udp_ingress_packets.load(Ordering::Relaxed),
            "udpIngressDrainBatches": self.udp_ingress_drain_batches.load(Ordering::Relaxed),
            "udpIngressDrainBudgetHits": self.udp_ingress_drain_budget_hits.load(Ordering::Relaxed),
            "udpIngressTruncated": self.udp_ingress_truncated.load(Ordering::Relaxed),
            "dnsFastPathActive": self.dns_fast_path_active.load(Ordering::Relaxed),
            "dnsFastPathMaximumActive": self.dns_fast_path_maximum_active.load(Ordering::Relaxed),
            "dnsFastPathQueued": self.dns_fast_path_queued.load(Ordering::Relaxed),
            "dnsFastPathQueueFull": self.dns_fast_path_queue_full.load(Ordering::Relaxed),
            "dnsFastPathCompleted": self.dns_fast_path_completed.load(Ordering::Relaxed),
            "dnsFastPathFailed": self.dns_fast_path_failed.load(Ordering::Relaxed),
            "dnsFastPathCancelled": self.dns_fast_path_cancelled.load(Ordering::Relaxed),
            "dnsUdpActorsOpened": self.dns_udp_actors_opened.load(Ordering::Relaxed),
            "dnsUdpActorsClosed": self.dns_udp_actors_closed.load(Ordering::Relaxed),
            "dnsUdpActorFatalExits": self.dns_udp_actor_fatal_exits.load(Ordering::Relaxed),
            "dnsUdpForwarderRecreated": self.dns_udp_forwarder_recreated.load(Ordering::Relaxed),
            "dnsUdpQueueWaitTimeouts": self.dns_udp_queue_wait_timeouts.load(Ordering::Relaxed),
            "dnsUdpPendingCurrent": self.dns_udp_pending_current.load(Ordering::Relaxed),
            "dnsUdpPendingMaximum": self.dns_udp_pending_maximum.load(Ordering::Relaxed),
            "dnsUdpPendingRejected": self.dns_udp_pending_rejected.load(Ordering::Relaxed),
            "dnsUdpIdExhausted": self.dns_udp_id_exhausted.load(Ordering::Relaxed),
            "dnsUdpRetries": self.dns_udp_retries.load(Ordering::Relaxed),
            "dnsUdpShutdownRequestsFailed": self.dns_udp_shutdown_requests_failed.load(Ordering::Relaxed),
            "proxyDnsUdpExecutorsOpened": self.proxy_dns_udp_executors_opened.load(Ordering::Relaxed),
            "proxyDnsUdpExecutorsReused": self.proxy_dns_udp_executors_reused.load(Ordering::Relaxed),
            "proxyDnsUdpExecutorsReset": self.proxy_dns_udp_executors_reset.load(Ordering::Relaxed),
            "proxyDnsHealthForwardersCurrent": self.proxy_dns_health_forwarders_current.load(Ordering::Relaxed),
            "proxyDnsHealthLeasesCurrent": self.proxy_dns_health_leases_current.load(Ordering::Relaxed),
            "proxyDnsUdpQueuedCurrent": self.proxy_dns_udp_queued_current.load(Ordering::Relaxed),
            "proxyDnsUdpQueuedBytesCurrent": self.proxy_dns_udp_queued_bytes_current.load(Ordering::Relaxed),
            "proxyDnsUdpPendingCurrent": self.proxy_dns_udp_pending_current.load(Ordering::Relaxed),
            "proxyDnsUdpPendingBytesCurrent": self.proxy_dns_udp_pending_bytes_current.load(Ordering::Relaxed),
            "proxyDnsUdpPendingMetadataBytesCurrent": self.proxy_dns_udp_pending_metadata_bytes_current.load(Ordering::Relaxed),
            "proxyDnsUdpPendingMetadataBytesMaximum": self.proxy_dns_udp_pending_metadata_bytes_maximum.load(Ordering::Relaxed),
            "proxyDnsUdpResponseBytesCurrent": self.proxy_dns_udp_response_bytes_current.load(Ordering::Relaxed),
            "proxyDnsUdpResponseBytesMaximum": self.proxy_dns_udp_response_bytes_maximum.load(Ordering::Relaxed),
            "proxyDnsUdpAbandoned": self.proxy_dns_udp_abandoned.load(Ordering::Relaxed),
            "proxyDnsUdpAbandonedBytes": self.proxy_dns_udp_abandoned_bytes.load(Ordering::Relaxed),
            "proxyDnsUdpExpired": self.proxy_dns_udp_expired.load(Ordering::Relaxed),
            "proxyDnsUdpExpiredBytes": self.proxy_dns_udp_expired_bytes.load(Ordering::Relaxed),
            "dnsTransportOwnersCurrent": self.dns_transport_owners_current.load(Ordering::Relaxed),
            "dnsTransportOwnersMaximum": self.dns_transport_owners_maximum.load(Ordering::Relaxed),
            "dnsTransportOwnersEvictedCurrent": self.dns_transport_owners_evicted_current.load(Ordering::Relaxed),
            "dnsTransportOwnersEvictedMaximum": self.dns_transport_owners_evicted_maximum.load(Ordering::Relaxed),
            "dnsTransportOwnerBytesCurrent": self.dns_transport_owner_bytes_current.load(Ordering::Relaxed),
            "dnsTransportOwnerBytesMaximum": self.dns_transport_owner_bytes_maximum.load(Ordering::Relaxed),
            "proxiedDoh3Cleanup": self.proxied_doh3_cleanup.snapshot(),
            "udpResponseValidated": self.hot.sum(|row|&row.udp_response_validated),
            "udpResponseCompatibilityUnverified": self.udp_response_compatibility_unverified.load(Ordering::Relaxed),
            "udpResponseDropped": self.udp_response_dropped.load(Ordering::Relaxed),
            "udpResponseDroppedBytes": self.udp_response_dropped_bytes.load(Ordering::Relaxed),
            "udpReplyQueued": self.udp_reply_queued.load(Ordering::Relaxed),
            "udpReplyQueueFull": self.udp_reply_queue_full.load(Ordering::Relaxed),
            "udpReplySent": self.hot.sum(|row|&row.udp_reply_sent),
            "udpReplySendWouldBlock": self.udp_reply_send_would_block.load(Ordering::Relaxed),
            "udpReplySocketRecreated": self.udp_reply_socket_recreated.load(Ordering::Relaxed),
            "udpReplySocketIdleEvicted": self.udp_reply_socket_idle_evicted.load(Ordering::Relaxed),
            "udpReplyFailed": self.udp_reply_failed.load(Ordering::Relaxed),
        });
        self.udp_cold.append_to(&mut snapshot);
        snapshot["udpProxyUploadCompleted"] =
            json!(self.udp_proxy_upload_completed.load(Ordering::Relaxed));
        snapshot["udpGenerationSnapshotReselected"] = json!(
            self.udp_generation_snapshot_reselected
                .load(Ordering::Relaxed)
        );
        snapshot["udpGenerationAdmissionRejected"] = json!(
            self.udp_generation_admission_rejected
                .load(Ordering::Relaxed)
        );
        snapshot["udpSessionQueuedDropped"] =
            json!(self.udp_session_queued_dropped.load(Ordering::Relaxed));
        snapshot["udpSessionQueuedDroppedBytes"] = json!(
            self.udp_session_queued_dropped_bytes
                .load(Ordering::Relaxed)
        );
        snapshot["udpResponsePackets"] = json!(self.hot.sum(|row| &row.udp_response_packets));
        snapshot["udpDispatchQueuedCurrent"] =
            json!(self.udp_work_count(ResidentUdpWorkStage::Dispatch));
        snapshot["udpSessionQueuedCurrent"] =
            json!(self.udp_work_count(ResidentUdpWorkStage::Session));
        snapshot["udpReplyQueuedCurrent"] = json!(self.udp_work_count(ResidentUdpWorkStage::Reply));
        snapshot["udpProcessingCurrent"] =
            json!(self.udp_work_count(ResidentUdpWorkStage::Processing));
        snapshot["udpIngressSyscalls"] = json!(self.udp_ingress_syscalls.load(Ordering::Relaxed));
        snapshot["udpIngressDatagrams"] = json!(self.udp_ingress_datagrams.load(Ordering::Relaxed));
        snapshot["udpIngressBatches"] =
            json!(self.udp_ingress_syscall_batches.load(Ordering::Relaxed));
        snapshot["udpIngressBatchDatagramsTotal"] = json!(
            self.udp_ingress_batch_datagrams_total
                .load(Ordering::Relaxed)
        );
        snapshot["udpIngressBatchMax"] = json!(self.udp_ingress_batch_max.load(Ordering::Relaxed));
        snapshot["udpIngressWouldBlock"] =
            json!(self.udp_ingress_would_block.load(Ordering::Relaxed));
        snapshot["udpIngressControlTruncated"] =
            json!(self.udp_ingress_control_truncated.load(Ordering::Relaxed));
        snapshot["udpIngressInvalid"] = json!(self.udp_ingress_invalid.load(Ordering::Relaxed));
        snapshot["udpSniffCapacityFallback"] =
            json!(self.udp_sniff_capacity_fallback.load(Ordering::Relaxed));
        snapshot["udpSniffCapacityRejected"] =
            json!(self.udp_sniff_capacity_rejected.load(Ordering::Relaxed));
        snapshot["udpSniffTimeoutFallback"] =
            json!(self.udp_sniff_timeout_fallback.load(Ordering::Relaxed));
        snapshot["udpSniffTimeoutRejected"] =
            json!(self.udp_sniff_timeout_rejected.load(Ordering::Relaxed));
        snapshot["udpSniffResourceBudgetFallback"] = json!(
            self.udp_sniff_resource_budget_fallback
                .load(Ordering::Relaxed)
        );
        snapshot["udpSniffResourceBudgetRejected"] = json!(
            self.udp_sniff_resource_budget_rejected
                .load(Ordering::Relaxed)
        );
        snapshot["udpReplySyscalls"] = json!(self.udp_reply_syscalls.load(Ordering::Relaxed));
        snapshot["udpReplyDatagrams"] = json!(self.hot.sum(|row| &row.udp_reply_datagrams));
        snapshot["udpReplyBatches"] = json!(self.udp_reply_batches.load(Ordering::Relaxed));
        snapshot["udpReplyBatchDatagramsTotal"] =
            json!(self.udp_reply_batch_datagrams_total.load(Ordering::Relaxed));
        snapshot["udpReplyBatchMax"] = json!(self.udp_reply_batch_max.load(Ordering::Relaxed));
        snapshot["udpReplyPartialFailures"] =
            json!(self.udp_reply_partial_failures.load(Ordering::Relaxed));
        snapshot["dnsUdpSendSyscalls"] = json!(self.dns_udp_send_syscalls.load(Ordering::Relaxed));
        snapshot["dnsUdpSendDatagrams"] =
            json!(self.dns_udp_send_datagrams.load(Ordering::Relaxed));
        snapshot["dnsUdpSendBatches"] = json!(self.dns_udp_send_batches.load(Ordering::Relaxed));
        snapshot["dnsUdpSendBatchDatagramsTotal"] = json!(
            self.dns_udp_send_batch_datagrams_total
                .load(Ordering::Relaxed)
        );
        snapshot["dnsUdpSendBatchMax"] = json!(self.dns_udp_send_batch_max.load(Ordering::Relaxed));
        snapshot["dnsUdpRecvSyscalls"] = json!(self.dns_udp_recv_syscalls.load(Ordering::Relaxed));
        snapshot["dnsUdpRecvDatagrams"] =
            json!(self.dns_udp_recv_datagrams.load(Ordering::Relaxed));
        snapshot["ss2022Replay"] = json!({
            "activeWindowsCurrent": self.ss2022_replay_active_windows_current.load(Ordering::Relaxed),
            "quarantinedSessionsCurrent": self.ss2022_replay_quarantined_sessions_current.load(Ordering::Relaxed),
            "retainedSessionsCurrent": self.ss2022_replay_retained_sessions_current.load(Ordering::Relaxed),
            "retainedSessionsMaximum": self.ss2022_replay_retained_sessions_maximum.load(Ordering::Relaxed),
            "estimatedBytesCurrent": self.ss2022_replay_estimated_bytes_current.load(Ordering::Relaxed),
            "estimatedBytesMaximum": self.ss2022_replay_estimated_bytes_maximum.load(Ordering::Relaxed),
            "replayRejections": self.ss2022_replay_rejections.load(Ordering::Relaxed),
            "lruEvictions": self.ss2022_replay_lru_evictions.load(Ordering::Relaxed),
            "ttlExpirations": self.ss2022_replay_ttl_expirations.load(Ordering::Relaxed),
            "saturationRejections": self.ss2022_replay_saturation_rejections.load(Ordering::Relaxed),
        });
        snapshot
    }
}
