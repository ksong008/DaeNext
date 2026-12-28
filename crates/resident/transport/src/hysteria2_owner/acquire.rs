use super::*;
use crate::quic_pressure::{credit, pressure, pressure_if};

impl Hysteria2OwnerRegistryHandle {
    pub async fn acquire(
        &self,
        binding: ResidentProxyBinding,
        caller: QuicEndpointCallerClass,
        deadline: AbsoluteDeadline,
    ) -> Result<Hysteria2TransportLease, String> {
        // Fixed bandwidth is per connection. A second transport would double
        // the configured rate, and would duplicate port-hopping sockets.
        let ordinary = matches!(
            &binding.plan().handler,
            ResidentProxyProtocolPlan::Hysteria2QuicTcp {
                max_tx: 0, max_rx: 0, port_hop_ports, ..
            } if port_hop_ports.is_empty()
        );
        if !ordinary
            || caller != QuicEndpointCallerClass::TcpData
            || self.resources
                == Hysteria2OwnerResourceProfile::from_runtime_profile(
                    ::lifecycle::ResidentRuntimeProfile::LowMemory,
                )
        {
            return self.acquire_owner(binding, caller, deadline, None).await;
        }
        let primary = self
            .acquire_owner(binding.clone(), caller, deadline, None)
            .await?;
        let owner = &primary.transport;
        let avoid_primary = pressure_if(
            deadline,
            || credit(owner.connection()),
            || {
                owner.demand.can_spill(|| {
                    let index = self.index.lock().unwrap_or_else(|p| p.into_inner());
                    !index.draining && index.cells.len() < self.resources.owner_limit()
                })
            },
        )
        .await;
        let (mut stream, mut secondary) = owner
            .demand
            .select_with_pressure(deadline, avoid_primary, |extra, until| {
                self.acquire_owner(binding, caller, until, Some((owner.instance_id, extra)))
            })
            .await;
        if let Some(other) = secondary.as_ref()
            && pressure(deadline, || credit(other.connection())).await
            && credit(owner.connection()).0 > credit(other.connection()).0
        {
            secondary = None;
            stream = owner.demand.primary();
        }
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
    ) -> Result<Hysteria2TransportLease, String> {
        let mut key = Hysteria2OwnerKey::for_binding(&binding);
        // A saturated stream connection can overflow the peer's QUIC
        // packet queue. All proxied UDP sessions for this binding share a
        // separate, lazily acquired connection under the same owner budget.
        if caller == QuicEndpointCallerClass::UdpData {
            let mut digest = Sha256::new();
            digest.update(b"dae/hysteria2-datagram-owner/v1");
            digest.update(key.digest);
            key.digest = digest.finalize().into();
        }

        if let Some((instance_id, _)) = &extra {
            let mut digest = Sha256::new();
            digest.update(b"dae/parallel-tcp/v1");
            digest.update(key.digest);
            digest.update(instance_id.to_be_bytes());
            key.digest = digest.finalize().into();
        }
        if key.generation != self.generation {
            return Err(format!(
                "Hysteria2 owner generation mismatch: requested={} active={}",
                key.generation.get(),
                self.generation.get()
            ));
        }
        let (cell, decision) = {
            let mut index = self
                .index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if index.draining {
                return Err("Hysteria2 owner registry is draining".to_owned());
            }
            let cell = if let Some(cell) = index.cells.get(&key) {
                Arc::clone(cell)
            } else {
                if index.cells.len() >= self.resources.owner_limit() {
                    self.metrics
                        .owner_limit_rejections
                        .fetch_add(1, Ordering::Relaxed);
                    return Err(format!(
                        "Hysteria2 owner budget is full ({})",
                        self.resources.owner_limit()
                    ));
                }
                let cell = Arc::new(Hysteria2OwnerCell::new());
                index.cells.insert(key, Arc::clone(&cell));
                cell
            };
            let decision = cell
                .begin_or_observe(deadline, &self.cancellation)
                .map_err(single_flight_error)?;
            (cell, decision)
        };

        match decision {
            SingleFlightDecision::Ready(owner) => {
                self.metrics
                    .cumulative_reuses
                    .fetch_add(1, Ordering::Relaxed);
                owner.try_lease()
            }
            SingleFlightDecision::Observe(observer) => {
                let owner = observer.wait().await.map_err(single_flight_error)?;
                self.metrics
                    .cumulative_reuses
                    .fetch_add(1, Ordering::Relaxed);
                owner.try_lease()
            }
            SingleFlightDecision::Build(builder) => {
                let (response, receiver) = oneshot::channel();
                let command = Hysteria2OwnerCommand::Build(Hysteria2BuildCommand {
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
                    let Hysteria2OwnerCommand::Build(command) = err.into_inner();
                    command.builder.publish_failed(PhysicalOwnerFailure::new(
                        OwnerFailureClass::Resource,
                        "hysteria2-owner-command-queue",
                    ));
                    if let Ok(snapshot) = cell.prepare_retry() {
                        registry::record_quiescent_owner_cell_removal(
                            &self.index,
                            &self.metrics,
                            key,
                            &cell,
                            snapshot.revision,
                        );
                    }
                    return Err("Hysteria2 owner command queue is unavailable".to_owned());
                }
                let owner = receiver.await.map_err(|_| {
                    "Hysteria2 owner runtime stopped during acquisition".to_owned()
                })??;
                owner.try_lease()
            }
        }
    }
}

pub(super) fn single_flight_error(error: SingleFlightError) -> String {
    match error {
        SingleFlightError::Cancelled(reason) => {
            format!("Hysteria2 owner acquisition cancelled: {reason:?}")
        }
        SingleFlightError::Failed(failure) => format!(
            "Hysteria2 owner construction failed: class={:?} operation={}",
            failure.class, failure.operation
        ),
        SingleFlightError::Draining(reason) => {
            format!("Hysteria2 owner registry is draining: {reason:?}")
        }
        SingleFlightError::Closed => "Hysteria2 owner registry is closed".to_owned(),
        SingleFlightError::Superseded => "Hysteria2 owner construction was superseded".to_owned(),
        SingleFlightError::RetryUnavailable(state) => {
            format!("Hysteria2 owner retry is unavailable from state {state:?}")
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[path = "../../tests/support/hysteria2_owner/acquire/helpers.rs"]
mod test_support;
