use super::*;

impl QuicEndpointMetricsRegistry {
    pub(super) fn snapshot(&self, generation: Option<OwnerGeneration>) -> Value {
        let generation_metrics = self.generation_metrics(generation);
        let records = self
            .live
            .iter()
            .map(|entry| &entry.record)
            .filter(|record| record.provenance.generation == generation)
            .collect::<Vec<_>>();
        let mut connecting = 0_u64;
        let mut ready = 0_u64;
        let mut failed = 0_u64;
        let mut draining = 0_u64;
        let mut closed = 0_u64;
        let mut udp4_fds = 0_u64;
        let mut udp6_fds = 0_u64;
        let mut endpoint_driver_tasks = 0_u64;
        let mut receive_slab_bytes = 0_u64;
        let mut quic_transport_bytes = 0_u64;
        let mut http3_bytes = 0_u64;
        let mut tls_bytes = 0_u64;
        let mut queue_bytes = 0_u64;
        let mut underlay_socket_bytes = 0_u64;
        let mut total_bytes = 0_u64;
        let mut udp_socket_charge_count = 0_u64;
        for record in &records {
            match record.state {
                PhysicalOwnerState::Connecting => connecting += 1,
                PhysicalOwnerState::Ready => ready += 1,
                PhysicalOwnerState::Failed => failed += 1,
                PhysicalOwnerState::Draining => draining += 1,
                PhysicalOwnerState::Closed => closed += 1,
            }
            if record.udp_fd_live {
                match record.provenance.family {
                    QuicEndpointAddressFamily::Ipv4 => udp4_fds += 1,
                    QuicEndpointAddressFamily::Ipv6 => udp6_fds += 1,
                }
            }
            if record.endpoint_driver_task_live {
                endpoint_driver_tasks += 1;
            }
            if record.endpoint_charge_live {
                let charge = record.provenance.charge;
                receive_slab_bytes += charge.receive_slab_bytes;
                quic_transport_bytes += charge.quic_transport_bytes;
                http3_bytes += charge.http3_bytes;
                tls_bytes += charge.tls_bytes;
                queue_bytes += charge.queue_bytes;
                underlay_socket_bytes += charge.underlay_socket_bytes;
                total_bytes += charge.total_bytes;
                udp_socket_charge_count += charge.udp_socket_count;
            }
        }
        let creations_total = generation_metrics
            .map(|metrics| {
                metrics
                    .creations
                    .iter()
                    .map(|(_, count)| *count)
                    .sum::<u64>()
            })
            .unwrap_or_default();
        let creations = generation_metrics
            .map(|metrics| {
                metrics
                    .creations
                    .iter()
                    .map(|(dimensions, count)| {
                        json!({
                            "protocol": dimensions.protocol.as_str(),
                            "callerClass": dimensions.caller.as_str(),
                            "addressFamily": dimensions.family.as_str(),
                            "underlay": dimensions.underlay.as_str(),
                            "count": count,
                        })
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let endpoints = records
            .iter()
            .map(|record| {
                let charge = record.provenance.charge;
                json!({
                    "protocol": record.provenance.protocol.as_str(),
                    "callerClass": record.provenance.caller.as_str(),
                    "generation": record.provenance.generation.map(OwnerGeneration::get),
                    "redactedKey": record.provenance.redacted_identity.report_value(),
                    "addressFamily": record.provenance.family.as_str(),
                    "underlay": record.provenance.underlay.as_str(),
                    "state": state_name(record.state),
                    "udpFdLive": record.udp_fd_live,
                    "endpointDriverTaskLive": record.endpoint_driver_task_live,
                    "closeEvidence": {
                        "explicitCloseRequested": record.explicit_close_requested,
                        "endpointHandlesReleased": record.endpoint_handles_released,
                        "waitIdleCompleted": record.wait_idle_completed,
                        "endpointDriverFinished": record.endpoint_driver_finished,
                    },
                    "chargedBytes": {
                        "live": record.endpoint_charge_live,
                        "receiveSlab": charge.receive_slab_bytes,
                        "quicTransport": charge.quic_transport_bytes,
                        "http3": charge.http3_bytes,
                        "tls": charge.tls_bytes,
                        "queue": charge.queue_bytes,
                        "underlaySockets": charge.underlay_socket_bytes,
                        "total": charge.total_bytes,
                        "maxUdpPayload": charge.max_udp_payload_bytes,
                        "receiveSegments": charge.receive_segments,
                        "batchSize": charge.batch_size,
                        "udpSocketCount": charge.udp_socket_count,
                    },
                    "admissionChargedBytes": record.provenance.admission_charge.total_bytes,
                })
            })
            .collect::<Vec<_>>();
        let (
            failed_transitions,
            draining_transitions,
            closed_transitions,
            explicit_close_requests,
            implicit_handle_releases,
            wait_idle_completions,
            endpoint_driver_completions,
        ) = generation_metrics
            .map(|metrics| {
                (
                    metrics.failed_transitions,
                    metrics.draining_transitions,
                    metrics.closed_transitions,
                    metrics.explicit_close_requests,
                    metrics.implicit_handle_releases,
                    metrics.wait_idle_completions,
                    metrics.endpoint_driver_completions,
                )
            })
            .unwrap_or_default();
        json!({
            "schema": QUIC_ENDPOINT_METRICS_SCHEMA,
            "schemaVersion": QUIC_ENDPOINT_METRICS_SCHEMA_VERSION,
            "generation": generation.map(OwnerGeneration::get),
            "cumulativeCreations": creations_total,
            "creationsByDimensions": creations,
            "liveStates": {
                "connecting": connecting,
                "ready": ready,
                "failed": failed,
                "draining": draining,
                "closed": closed,
                "total": records.len(),
            },
            "stateTransitions": {
                "failed": failed_transitions,
                "draining": draining_transitions,
                "closed": closed_transitions,
            },
            "closeEvidence": {
                "explicitCloseRequests": explicit_close_requests,
                "implicitHandleReleases": implicit_handle_releases,
                "waitIdleCompletions": wait_idle_completions,
                "endpointDriverCompletions": endpoint_driver_completions,
            },
            "udpFds": { "ipv4": udp4_fds, "ipv6": udp6_fds },
            "endpointDriverTasks": {
                "live": endpoint_driver_tasks,
                "measurement": "quinn-endpoint-driver-future",
            },
            "chargedBytes": {
                "receiveSlab": receive_slab_bytes,
                "quicTransport": quic_transport_bytes,
                "http3": http3_bytes,
                "tls": tls_bytes,
                "queue": queue_bytes,
                "underlaySockets": underlay_socket_bytes,
                "total": total_bytes,
                "udpSocketCount": udp_socket_charge_count,
            },
            "chargeModel": charge_model_json(),
            "admission": admission_snapshot(),
            "endpoints": endpoints,
            "closeJoinEvidenceComplete": true,
            "admissionEnforced": true,
        })
    }

    pub(super) fn runtime_snapshot(&self, current_generation: OwnerGeneration) -> Value {
        let mut current = self.snapshot(Some(current_generation));
        let other_live_generations = self
            .generations
            .iter()
            .filter_map(|entry| entry.generation)
            .filter(|generation| *generation != current_generation)
            .filter(|generation| self.generation_has_live_endpoint(Some(*generation)))
            .map(|generation| self.snapshot(Some(generation)))
            .collect::<Vec<_>>();
        let inactive_generation_history = self
            .generations
            .iter()
            .filter_map(|entry| entry.generation)
            .filter(|generation| *generation != current_generation)
            .filter(|generation| !self.generation_has_live_endpoint(Some(*generation)))
            .map(|generation| self.snapshot(Some(generation)))
            .collect::<Vec<_>>();
        current["inventoryScope"] = json!("current-plus-unassigned-and-other-live");
        current["unassigned"] = self.snapshot(None);
        current["otherLiveGenerations"] = json!(other_live_generations);
        current["allLive"] = self.all_live_summary();
        current["inactiveGenerationHistory"] = json!(inactive_generation_history);
        current["observabilityProfile"] = json!({
            "model": QUIC_ENDPOINT_OBSERVABILITY_MODEL,
            "modelVersion": QUIC_ENDPOINT_OBSERVABILITY_MODEL_VERSION,
            "retainedInactiveGenerations": self.inactive_generation_retention,
            "liveGenerationsAlwaysRetained": true,
            "inactiveRetentionOrder": "highest-generation-id",
            "cumulativeCreationRetention": "current-and-bounded-inactive-generations",
        });
        current
    }

    fn all_live_summary(&self) -> Value {
        let mut states = [0_u64; 5];
        let mut udp4_fds = 0_u64;
        let mut udp6_fds = 0_u64;
        let mut endpoint_driver_tasks = 0_u64;
        let mut charged_bytes = 0_u64;
        for entry in &self.live {
            let record = &entry.record;
            let state_index = match record.state {
                PhysicalOwnerState::Connecting => 0,
                PhysicalOwnerState::Ready => 1,
                PhysicalOwnerState::Failed => 2,
                PhysicalOwnerState::Draining => 3,
                PhysicalOwnerState::Closed => 4,
            };
            states[state_index] += 1;
            if record.udp_fd_live {
                match record.provenance.family {
                    QuicEndpointAddressFamily::Ipv4 => udp4_fds += 1,
                    QuicEndpointAddressFamily::Ipv6 => udp6_fds += 1,
                }
            }
            if record.endpoint_driver_task_live {
                endpoint_driver_tasks += 1;
            }
            if record.endpoint_charge_live {
                charged_bytes += record.provenance.charge.total_bytes;
            }
        }
        json!({
            "total": self.live.len(),
            "states": {
                "connecting": states[0],
                "ready": states[1],
                "failed": states[2],
                "draining": states[3],
                "closed": states[4],
            },
            "udpFds": { "ipv4": udp4_fds, "ipv6": udp6_fds },
            "endpointDriverTasks": endpoint_driver_tasks,
            "chargedBytes": charged_bytes,
        })
    }
}
