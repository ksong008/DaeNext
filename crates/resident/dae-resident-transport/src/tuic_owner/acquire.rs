use super::*;

impl TuicOwnerRegistryHandle {
    pub async fn acquire(
        &self,
        binding: ResidentProxyBinding,
        caller: QuicEndpointCallerClass,
        deadline: AbsoluteDeadline,
    ) -> Result<TuicTransportLease, String> {
        if caller != QuicEndpointCallerClass::TcpData
            || self.resources
                == TuicOwnerResourceProfile::from_runtime_profile(
                    dae_resident_core::ResidentRuntimeProfile::LowMemory,
                )
        {
            return self.acquire_owner(binding, caller, deadline, None).await;
        }
        let primary = self
            .acquire_owner(binding.clone(), caller, deadline, None)
            .await?;
        let owner = &primary.transport;
        let (stream, secondary) = owner
            .demand
            .select(deadline, |extra, until| {
                self.acquire_owner(binding, caller, until, Some((owner.instance_id, extra)))
            })
            .await;
        let mut lease = secondary.unwrap_or(primary);
        lease._stream = Some(stream);
        Ok(lease)
    }

    async fn acquire_owner(
        &self,
        binding: ResidentProxyBinding,
        caller: QuicEndpointCallerClass,
        deadline: AbsoluteDeadline,
        extra: Option<(u64, Arc<Extra>)>,
    ) -> Result<TuicTransportLease, String> {
        let mut key = TuicOwnerKey::for_binding(&binding)?;

        if let Some((instance_id, _)) = &extra {
            let mut digest = Sha256::new();
            digest.update(b"dae/parallel-tcp/v1");
            digest.update(key.digest);
            digest.update(instance_id.to_be_bytes());
            key.digest = digest.finalize().into();
        }
        if key.generation != self.generation {
            return Err(format!(
                "TUIC owner generation mismatch: requested={} active={}",
                key.generation.get(),
                self.generation.get()
            ));
        }
        let cell = {
            let mut index = self
                .index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if index.draining {
                return Err("TUIC owner registry is draining".to_owned());
            }
            if let Some(cell) = index.cells.get(&key) {
                Arc::clone(cell)
            } else {
                if index.cells.len() >= self.resources.owner_limit() {
                    self.metrics
                        .owner_limit_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(format!(
                        "TUIC owner budget is full ({})",
                        self.resources.owner_limit()
                    ));
                }
                let cell = Arc::new(TuicOwnerCell::new());
                index.cells.insert(key, Arc::clone(&cell));
                cell
            }
        };

        match cell
            .begin_or_observe(deadline, &self.cancellation)
            .map_err(tuic_single_flight_error)?
        {
            SingleFlightDecision::Ready(owner) => {
                self.metrics
                    .cumulative_reuses
                    .fetch_add(1, Ordering::Relaxed);
                owner.try_lease()
            }
            SingleFlightDecision::Observe(observer) => {
                let owner = observer.wait().await.map_err(tuic_single_flight_error)?;
                self.metrics
                    .cumulative_reuses
                    .fetch_add(1, Ordering::Relaxed);
                owner.try_lease()
            }
            SingleFlightDecision::Build(builder) => {
                let (response, receiver) = oneshot::channel();
                let command = TuicOwnerCommand::Build(TuicBuildCommand {
                    extra: extra.map(|(_, lane)| lane),
                    key,
                    cell: Arc::clone(&cell),
                    builder,
                    binding,
                    caller,
                    deadline,
                    response,
                });
                if let Err(err) = self.sender.try_send(command) {
                    self.metrics
                        .command_queue_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    let TuicOwnerCommand::Build(command) = err.into_inner();
                    command.builder.publish_failed(PhysicalOwnerFailure::new(
                        OwnerFailureClass::Resource,
                        "tuic-owner-command-queue",
                    ));
                    let _ = cell.prepare_retry();
                    return Err("TUIC owner command queue is unavailable".to_owned());
                }
                let remaining = deadline
                    .remaining_at(Instant::now())
                    .ok_or_else(|| "TUIC owner acquisition deadline elapsed".to_owned())?;
                let owner = time::timeout(remaining, receiver)
                    .await
                    .map_err(|_| "TUIC owner acquisition timeout".to_owned())?
                    .map_err(|_| "TUIC owner runtime stopped during acquisition".to_owned())??;
                owner.try_lease()
            }
        }
    }

    pub fn metrics_snapshot(&self) -> Value {
        let index = self
            .index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        json!({
            "schemaVersion": 1,
            "owner": "resident-tuic-owner-registry",
            "generation": self.generation.get(),
            "draining": index.draining,
            "registeredKeys": index.cells.len(),
            "activeOwners": self.metrics.active_owners.load(Ordering::Relaxed),
            "highWaterOwners": self.metrics.high_water_owners.load(Ordering::Relaxed),
            "activeLogicalLeases": self.metrics.active_leases.load(Ordering::Relaxed),
            "highWaterLogicalLeases": self.metrics.high_water_leases.load(Ordering::Relaxed),
            "activeUdpAssociations": self.metrics.active_udp_associations.load(Ordering::Relaxed),
            "highWaterUdpAssociations": self.metrics.high_water_udp_associations.load(Ordering::Relaxed),
            "activeAssociationQuarantine": self.metrics.active_association_quarantine.load(Ordering::Relaxed),
            "highWaterAssociationQuarantine": self.metrics.high_water_association_quarantine.load(Ordering::Relaxed),
            "currentUdpQueuedBytes": self.metrics.current_udp_queued_bytes.load(Ordering::Relaxed),
            "highWaterUdpQueuedBytes": self.metrics.high_water_udp_queued_bytes.load(Ordering::Relaxed),
            "cumulativeBuilds": self.metrics.cumulative_builds.load(Ordering::Relaxed),
            "cumulativeBuildFailures": self.metrics.cumulative_build_failures.load(Ordering::Relaxed),
            "cumulativeReuses": self.metrics.cumulative_reuses.load(Ordering::Relaxed),
            "cumulativeUdpDatagrams": self.metrics.cumulative_udp_datagrams.load(Ordering::Relaxed),
            "cumulativeUdpStreamPackets": self.metrics.cumulative_udp_stream_packets.load(Ordering::Relaxed),
            "malformedUdpDatagrams": self.metrics.malformed_udp_datagrams.load(Ordering::Relaxed),
            "malformedUdpStreams": self.metrics.malformed_udp_streams.load(Ordering::Relaxed),
            "unknownUdpAssociations": self.metrics.unknown_udp_associations.load(Ordering::Relaxed),
            "lateUdpAssociations": self.metrics.late_udp_associations.load(Ordering::Relaxed),
            "associationLimitRejections": self.metrics.association_limit_rejections.load(Ordering::Relaxed),
            "associationQueueDrops": self.metrics.association_queue_drops.load(Ordering::Relaxed),
            "associationQueueByteDrops": self.metrics.association_queue_byte_drops.load(Ordering::Relaxed),
            "ownerLimitRejections": self.metrics.owner_limit_rejections.load(Ordering::Relaxed),
            "commandQueueRejections": self.metrics.command_queue_rejections.load(Ordering::Relaxed),
            "logicalLeaseRejections": self.metrics.logical_lease_rejections.load(Ordering::Relaxed),
            "dissociateCommands": self.metrics.dissociate_commands.load(Ordering::Relaxed),
            "dissociateFailures": self.metrics.dissociate_failures.load(Ordering::Relaxed),
            "heartbeatCommands": self.metrics.heartbeat_commands.load(Ordering::Relaxed),
            "heartbeatFailures": self.metrics.heartbeat_failures.load(Ordering::Relaxed),
            "registryOwnershipReleased": self.metrics.active_owners.load(Ordering::Acquire) == 0,
            "endpointDrain": {
                "requested": self.metrics.endpoint_drain_requested.load(Ordering::Acquire),
                "completed": self.metrics.endpoint_drain_completed.load(Ordering::Acquire),
                "timedOut": self.metrics.endpoint_drain_timed_out.load(Ordering::Acquire),
            },
            "shutdownTimedOut": self.metrics.shutdown_timed_out.load(Ordering::Relaxed),
            "budget": {
                "owners": self.resources.owner_limit(),
                "commandQueueDepth": self.resources.command_queue_depth(),
                "logicalLeasesPerOwner": self.resources.logical_lease_limit(),
                "udpAssociationsPerOwner": self.resources.udp_association_limit(),
                "udpAssociationQueueDepth": self.resources.udp_association_queue_depth(),
                "udpAssociationQueueBytes": self.resources.udp_association_queue_bytes(),
                "udpOwnerQueueBytes": self.resources.udp_owner_queue_bytes(),
                "associationQuarantineLimit": self.resources.association_quarantine_limit(),
                "associationQuarantineTtlMs": self.resources.association_quarantine_ttl().as_millis(),
                "retryCooldownMs": self.resources.retry_cooldown().as_millis(),
            },
        })
    }
}

pub(super) fn tuic_single_flight_error(error: SingleFlightError) -> String {
    match error {
        SingleFlightError::Cancelled(reason) => {
            format!("TUIC owner acquisition cancelled: {reason:?}")
        }
        SingleFlightError::Failed(failure) => format!(
            "TUIC owner construction failed: class={:?} operation={}",
            failure.class, failure.operation
        ),
        SingleFlightError::Draining(reason) => {
            format!("TUIC owner registry is draining: {reason:?}")
        }
        SingleFlightError::Closed => "TUIC owner registry is closed".to_owned(),
        SingleFlightError::Superseded => "TUIC owner construction was superseded".to_owned(),
        SingleFlightError::RetryUnavailable(state) => {
            format!("TUIC owner retry is unavailable from state {state:?}")
        }
    }
}
