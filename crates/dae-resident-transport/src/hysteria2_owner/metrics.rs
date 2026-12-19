use super::*;

impl Hysteria2OwnerRegistryHandle {
    pub fn metrics_snapshot(&self) -> Value {
        let index = self
            .index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut cell_states = [0_usize; 5];
        for cell in index.cells.values() {
            let state_index = match cell.snapshot().state {
                PhysicalOwnerState::Connecting => 0,
                PhysicalOwnerState::Ready => 1,
                PhysicalOwnerState::Failed => 2,
                PhysicalOwnerState::Draining => 3,
                PhysicalOwnerState::Closed => 4,
            };
            cell_states[state_index] += 1;
        }
        let padding = hysteria2_padding_metrics_snapshot();
        let capabilities = dae_outbound_quic::hysteria2::hysteria2_capability_ledger()
            .iter()
            .map(|entry| {
                json!({
                    "capability": entry.capability,
                    "disposition": entry.disposition.as_str(),
                    "reason": entry.reason,
                })
            })
            .collect::<Vec<_>>();
        json!({
            "schemaVersion": 3,
            "owner": "resident-hysteria2-owner-registry",
            "generation": self.generation.get(),
            "draining": index.draining,
            "registeredKeys": index.cells.len(),
            "registeredBindings": index.binding_count(),
            "registeredKeyStates": {
                "connecting": cell_states[0],
                "ready": cell_states[1],
                "failedCooldown": cell_states[2],
                "draining": cell_states[3],
                "closed": cell_states[4],
            },
            "activeOwners": self.metrics.active_owners.load(Ordering::Relaxed),
            "highWaterOwners": self.metrics.high_water_owners.load(Ordering::Relaxed),
            "activeLogicalLeases": self.metrics.active_leases.load(Ordering::Relaxed),
            "highWaterLogicalLeases": self.metrics.high_water_leases.load(Ordering::Relaxed),
            "activeUdpSessions": self.metrics.active_udp_sessions.load(Ordering::Relaxed),
            "highWaterUdpSessions": self.metrics.high_water_udp_sessions.load(Ordering::Relaxed),
            "cumulativeBuilds": self.metrics.cumulative_builds.load(Ordering::Relaxed),
            "cumulativeBuildFailures": self.metrics.cumulative_build_failures.load(Ordering::Relaxed),
            "failureCleanupTimeouts": self.metrics.failure_cleanup_timeouts.load(Ordering::Relaxed),
            "failedCellEvictions": self.metrics.failed_cell_evictions.load(Ordering::Relaxed),
            "failedCellRemovalMisses": self.metrics.failed_cell_removal_misses.load(Ordering::Relaxed),
            "cumulativeReuses": self.metrics.cumulative_reuses.load(Ordering::Relaxed),
            "cumulativeUdpDatagrams": self.metrics.cumulative_udp_datagrams.load(Ordering::Relaxed),
            "malformedUdpDatagrams": self.metrics.malformed_udp_datagrams.load(Ordering::Relaxed),
            "unknownUdpSessions": self.metrics.unknown_udp_sessions.load(Ordering::Relaxed),
            "lateUdpSessions": self.metrics.late_udp_sessions.load(Ordering::Relaxed),
            "udpSessionQueueDrops": self.metrics.udp_session_queue_drops.load(Ordering::Relaxed),
            "udpSessionQueueByteDrops": self.metrics.udp_session_queue_byte_drops.load(Ordering::Relaxed),
            "udpSessionRejections": self.metrics.udp_session_rejections.load(Ordering::Relaxed),
            "currentUdpQueuedBytes": self.metrics.current_udp_queued_bytes.load(Ordering::Relaxed),
            "highWaterUdpQueuedBytes": self.metrics.high_water_udp_queued_bytes.load(Ordering::Relaxed),
            "activeUdpSessionQuarantine": self.metrics.active_udp_session_quarantine.load(Ordering::Relaxed),
            "highWaterUdpSessionQuarantine": self.metrics.high_water_udp_session_quarantine.load(Ordering::Relaxed),
            "ownerLimitRejections": self.metrics.owner_limit_rejections.load(Ordering::Relaxed),
            "commandQueueRejections": self.metrics.command_queue_rejections.load(Ordering::Relaxed),
            "logicalLeaseRejections": self.metrics.logical_lease_rejections.load(Ordering::Relaxed),
            "registryOwnershipReleased": self.metrics.active_owners.load(Ordering::Acquire) == 0,
            "endpointDrain": {
                "requested": self.metrics.endpoint_drain_requested.load(Ordering::Acquire),
                "completed": self.metrics.endpoint_drain_completed.load(Ordering::Acquire),
                "idleCompleted": self.metrics.endpoint_drain_idle_completed.load(Ordering::Acquire),
                "forcedReleased": self.metrics.endpoint_drain_forced_released.load(Ordering::Acquire),
                "timedOut": self.metrics.endpoint_drain_timed_out.load(Ordering::Acquire),
            },
            "shutdownTimedOut": self.metrics.shutdown_timed_out.load(Ordering::Relaxed),
            "portHopping": self.metrics.port_hopping.snapshot(),
            "capabilityLedger": {
                "bounded": true,
                "entries": capabilities,
            },
            "padding": {
                "scope": "process-wide Hysteria2 auth and TCP request generation",
                "contentRecorded": false,
                "auth": {
                    "range": {
                        "minimumInclusive": dae_outbound_quic::hysteria2::HYSTERIA2_AUTH_PADDING_MIN,
                        "maximumExclusive": dae_outbound_quic::hysteria2::HYSTERIA2_AUTH_PADDING_MAX_EXCLUSIVE,
                    },
                    "samples": padding.auth_samples,
                    "bytes": padding.auth_bytes,
                    "minimumObserved": padding.auth_min_observed,
                    "maximumObserved": padding.auth_max_observed,
                },
                "tcpRequest": {
                    "range": {
                        "minimumInclusive": dae_outbound_quic::hysteria2::HYSTERIA2_TCP_REQUEST_PADDING_MIN,
                        "maximumExclusive": dae_outbound_quic::hysteria2::HYSTERIA2_TCP_REQUEST_PADDING_MAX_EXCLUSIVE,
                    },
                    "samples": padding.tcp_request_samples,
                    "bytes": padding.tcp_request_bytes,
                    "minimumObserved": padding.tcp_request_min_observed,
                    "maximumObserved": padding.tcp_request_max_observed,
                },
            },
            "congestion": {
                "activeControllers": {
                    "brutal": self.metrics.active_brutal_controllers.load(Ordering::Relaxed),
                    "bbr": self.metrics.active_bbr_controllers.load(Ordering::Relaxed),
                    "reno": self.metrics.active_reno_controllers.load(Ordering::Relaxed),
                },
                "highWaterControllers": {
                    "brutal": self.metrics.high_water_brutal_controllers.load(Ordering::Relaxed),
                    "bbr": self.metrics.high_water_bbr_controllers.load(Ordering::Relaxed),
                    "reno": self.metrics.high_water_reno_controllers.load(Ordering::Relaxed),
                },
                "cumulativeServerResponses": {
                    "auto": self.metrics.cumulative_bandwidth_auto.load(Ordering::Relaxed),
                    "zero": self.metrics.cumulative_bandwidth_zero.load(Ordering::Relaxed),
                    "known": self.metrics.cumulative_bandwidth_known.load(Ordering::Relaxed),
                },
                "lastNegotiated": {
                    "maxTx": self.metrics.last_max_tx.load(Ordering::Relaxed),
                    "maxRx": self.metrics.last_max_rx.load(Ordering::Relaxed),
                    "serverRx": self.metrics.last_server_rx.load(Ordering::Relaxed),
                    "effectiveTx": self.metrics.last_effective_tx.load(Ordering::Relaxed),
                    "controller": match self.metrics.last_controller.load(Ordering::Relaxed) {
                        1 => "brutal",
                        2 => "bbr",
                        3 => "reno",
                        _ => "pending",
                    },
                    "bbrProfile": match self.metrics.last_bbr_profile.load(Ordering::Relaxed) {
                        1 => "standard",
                        2 => "conservative",
                        3 => "aggressive",
                        _ => "pending",
                    },
                    "lossCompensation": self.metrics.last_loss_compensation.load(Ordering::Relaxed),
                },
            },
            "budget": {
                "owners": self.resources.owner_limit() * 2,
                "bindings": self.resources.owner_limit(),
                "commandQueueDepth": self.resources.command_queue_depth(),
                "logicalLeaseAdmission": {
                    "mode": if self.resources.logical_lease_limit().is_some() { "fixed" } else { "automatic" },
                    "fixedLimit": self.resources.logical_lease_limit(),
                    "softWatermark": self.resources.logical_lease_soft_watermark(),
                },
                "udpSessionAdmission": {
                    "mode": if self.resources.udp_session_limit().is_some() { "fixed" } else { "automatic" },
                    "fixedLimit": self.resources.udp_session_limit(),
                    "softWatermark": self.resources.udp_session_soft_watermark(),
                },
                "udpSessionQueueDepth": self.resources.udp_session_queue_depth(),
                "udpSessionQueueBytes": self.resources.udp_session_queue_bytes(),
                "udpOwnerQueueBytes": self.resources.udp_owner_queue_bytes(),
                "udpSessionQuarantineLimit": self.resources.udp_session_quarantine_limit(),
                "udpSessionQuarantineTtlMs": self.resources.udp_session_quarantine_ttl().as_millis(),
                "retryCooldownMs": self.resources.retry_cooldown().as_millis(),
                "initialConnectAttemptLimit": self.resources.initial_connect_attempt_limit(),
                "portHopTransitionSocketLimit": self.resources.port_hop_transition_socket_limit(),
            },
        })
    }
}
