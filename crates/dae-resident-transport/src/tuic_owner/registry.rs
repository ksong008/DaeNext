use super::*;

use super::io::{run_tuic_control_writer, run_tuic_transport_reader};

struct TuicRegistryOwnershipReconciler {
    metrics: Arc<TuicOwnerRegistryMetrics>,
    index: Arc<Mutex<TuicOwnerIndex>>,
    shutdown_finished: bool,
}

impl TuicRegistryOwnershipReconciler {
    fn new(metrics: Arc<TuicOwnerRegistryMetrics>, index: Arc<Mutex<TuicOwnerIndex>>) -> Self {
        Self {
            metrics,
            index,
            shutdown_finished: false,
        }
    }

    fn finish_shutdown(&mut self) {
        self.shutdown_finished = true;
    }
}

impl Drop for TuicRegistryOwnershipReconciler {
    fn drop(&mut self) {
        let cells = {
            let mut index = self
                .index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            index.draining = true;
            index
                .cells
                .drain()
                .map(|(_, cell)| cell)
                .collect::<Vec<_>>()
        };
        for cell in cells {
            cell.begin_drain(OwnerDrainReason::Shutdown);
            cell.close();
        }
        self.metrics.active_owners.store(0, Ordering::Release);
        if !self.shutdown_finished {
            self.metrics
                .shutdown_timed_out
                .store(true, Ordering::Release);
        }
    }
}

struct TuicEndpointDrainGuard {
    metrics: Arc<TuicOwnerRegistryMetrics>,
    requested: usize,
    finished: bool,
}

impl TuicEndpointDrainGuard {
    fn new(metrics: Arc<TuicOwnerRegistryMetrics>, requested: usize) -> Self {
        metrics.begin_endpoint_drain(requested);
        Self {
            metrics,
            requested,
            finished: false,
        }
    }

    fn finish(mut self, report: QuicEndpointDrainReport) {
        self.metrics.finish_endpoint_drain(report);
        self.finished = true;
    }
}

impl Drop for TuicEndpointDrainGuard {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.metrics
            .endpoint_drain_timed_out
            .store(self.requested, Ordering::Release);
        self.metrics
            .shutdown_timed_out
            .store(true, Ordering::Release);
    }
}

pub(super) async fn run_tuic_owner_registry(
    mut receiver: mpsc::Receiver<TuicOwnerCommand>,
    index: Arc<Mutex<TuicOwnerIndex>>,
    cancellation: OwnerCancellationSignal,
    resources: TuicOwnerResourceProfile,
    metrics: Arc<TuicOwnerRegistryMetrics>,
    stop: SharedResidentStopSignal,
) {
    let session_cache = Some(dae_outbound_quic::boring_quic::new_boring_quic_session_cache());
    let mut ownership_reconciler =
        TuicRegistryOwnershipReconciler::new(Arc::clone(&metrics), Arc::clone(&index));
    let mut tasks = JoinSet::new();
    let mut retirements = JoinSet::new();
    let mut owners = HashMap::<TuicOwnerKey, TuicOwnedTransport>::new();
    let mut stop_listener = stop.listener();
    loop {
        tokio::select! {
            biased;
            _ = stop_listener.cancelled() => break,
            command = receiver.recv() => match command {
                Some(TuicOwnerCommand::Build(command)) => {
                    let metrics = Arc::clone(&metrics);
                    let session_cache = session_cache.clone();
                    tasks.spawn(async move {
                        TuicRegistryTaskCompletion::Build(
                            run_tuic_owner_build(command, resources, metrics, session_cache).await,
                        )
                    });
                }
                None => break,
            },
            completion = tasks.join_next(), if !tasks.is_empty() => {
                match completion {
                    Some(Ok(TuicRegistryTaskCompletion::Build(completion))) => {
                        if let Some(mut owner) = completion.owner {
                            let connection = owner.shared.connection.clone();
                            let instance_id = owner.shared.instance_id;
                            let udp_relay_mode = owner.shared.udp_relay_mode;
                            let udp_associations = Arc::clone(&owner.shared.udp_associations);
                            let reader_metrics = Arc::clone(&metrics);
                            let control_receiver = owner
                                .control_receiver
                                .take()
                                .expect("new TUIC owner has one control receiver");
                            let leases = Arc::clone(&owner.shared.leases);
                            let associations = Arc::clone(&owner.shared.udp_associations);
                            let control_metrics = Arc::clone(&metrics);
                            let previous = owners.insert(completion.key, owner);
                            metrics.owner_opened();
                            if let Some(previous) = previous {
                                enqueue_tuic_retirement(
                                    &mut retirements,
                                    previous,
                                    Arc::clone(&metrics),
                                    resources.owner_limit(),
                                    &stop,
                                )
                                .await;
                            }
                            let read_connection = connection.clone();
                            tasks.spawn(async move {
                                TuicRegistryTaskCompletion::Transport(
                                    run_tuic_transport_reader(
                                        completion.key,
                                        instance_id,
                                        read_connection,
                                        udp_associations,
                                        reader_metrics,
                                        udp_relay_mode,
                                        resources,
                                    )
                                    .await,
                                )
                            });
                            tasks.spawn(async move {
                                run_tuic_control_writer(
                                    connection,
                                    control_receiver,
                                    leases,
                                    associations,
                                    control_metrics,
                                )
                                .await;
                                TuicRegistryTaskCompletion::Transport(
                                    TuicTransportEvent::ControlStopped {
                                        key: completion.key,
                                        instance_id,
                                    },
                                )
                            });
                        }
                    }
                    Some(Ok(TuicRegistryTaskCompletion::Transport(
                        TuicTransportEvent::Closed { key, instance_id },
                    ))) => {
                        retire_tuic_owner(
                            &mut owners,
                            &index,
                            &metrics,
                            &mut retirements,
                            resources.owner_limit(),
                            (key, instance_id),
                            &stop,
                        )
                        .await;
                    }
                    Some(Ok(TuicRegistryTaskCompletion::Transport(
                        TuicTransportEvent::ControlStopped { key, instance_id },
                    ))) => {
                        let unexpected = owners
                            .get(&key)
                            .is_some_and(|owner| {
                                owner.shared.instance_id == instance_id
                                    && !owner.shared.udp_associations.is_closed()
                            });
                        if unexpected {
                            retire_tuic_owner(
                                &mut owners,
                                &index,
                                &metrics,
                                &mut retirements,
                                resources.owner_limit(),
                                (key, instance_id),
                                &stop,
                            )
                            .await;
                        }
                    }
                    Some(Err(_)) | None => {}
                }
            }
            retired = retirements.join_next(), if !retirements.is_empty() => {
                let _ = retired;
            }
        }
    }

    cancellation.cancel(dae_runtime_control::OwnerCancellation::GenerationDraining);
    receiver.close();
    let cells = {
        let mut index = index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        index.draining = true;
        let cells = index.cells.values().cloned().collect::<Vec<_>>();
        index.cells.clear();
        cells
    };
    for cell in &cells {
        cell.begin_drain(OwnerDrainReason::Shutdown);
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    let mut endpoints = Vec::with_capacity(owners.len());
    for (_, owner) in owners.drain() {
        endpoints.push(owner.shared.begin_close());
        metrics.owner_closed();
    }
    for cell in cells {
        cell.close();
    }
    while retirements.join_next().await.is_some() {}
    let drain_guard = TuicEndpointDrainGuard::new(Arc::clone(&metrics), endpoints.len());
    let deadline = time::Instant::now() + RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE;
    let report = shutdown_quic_endpoints_until(endpoints, deadline).await;
    drain_guard.finish(report);
    if let Some(session_cache) = session_cache {
        let _ = session_cache.clear();
    }
    ownership_reconciler.finish_shutdown();
}

async fn retire_tuic_owner(
    owners: &mut HashMap<TuicOwnerKey, TuicOwnedTransport>,
    index: &Arc<Mutex<TuicOwnerIndex>>,
    metrics: &Arc<TuicOwnerRegistryMetrics>,
    retirements: &mut JoinSet<()>,
    retirement_limit: usize,
    (key, instance_id): (TuicOwnerKey, u64),
    stop: &SharedResidentStopSignal,
) {
    let is_current = owners
        .get(&key)
        .is_some_and(|owner| owner.shared.instance_id == instance_id);
    if !is_current {
        return;
    }
    let Some(owner) = owners.remove(&key) else {
        return;
    };
    {
        let mut index = index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if index
            .cells
            .get(&key)
            .is_some_and(|cell| Arc::ptr_eq(cell, &owner.cell))
        {
            index.cells.remove(&key);
        }
    }
    enqueue_tuic_retirement(
        retirements,
        owner,
        Arc::clone(metrics),
        retirement_limit,
        stop,
    )
    .await;
}

async fn enqueue_tuic_retirement(
    retirements: &mut JoinSet<()>,
    owner: TuicOwnedTransport,
    metrics: Arc<TuicOwnerRegistryMetrics>,
    limit: usize,
    stop: &SharedResidentStopSignal,
) {
    while retirements.len() >= limit.max(1) {
        if dae_resident_core::run_until_resident_stop(stop, retirements.join_next())
            .await
            .is_none()
        {
            break;
        }
    }
    owner.cell.begin_drain(OwnerDrainReason::Fault);
    let stop = Arc::clone(stop);
    retirements.spawn(async move {
        let endpoint = owner.shared.begin_close();
        wait_quic_endpoint_idle_after_close_or_stop(&endpoint, &stop).await;
        owner.cell.close();
        metrics.owner_closed();
    });
}

async fn run_tuic_owner_build(
    command: TuicBuildCommand,
    resources: TuicOwnerResourceProfile,
    metrics: Arc<TuicOwnerRegistryMetrics>,
    session_cache: Option<dae_outbound_quic::boring_quic::BoringQuicSessionCache>,
) -> TuicBuildCompletion {
    metrics.cumulative_builds.fetch_add(1, Ordering::Relaxed);
    let result = build_tuic_transport(
        command.key,
        command.binding,
        command.caller,
        command.deadline,
        Arc::clone(&metrics),
        resources,
        session_cache,
    )
    .await;
    match result {
        Ok((transport, control_receiver)) => {
            let owner = command.builder.publish_ready(transport);
            match owner {
                Ok(shared) => {
                    let _ = command.response.send(Ok(Arc::clone(&shared)));
                    TuicBuildCompletion {
                        key: command.key,
                        owner: Some(TuicOwnedTransport {
                            shared,
                            cell: Arc::clone(&command.cell),
                            control_receiver: Some(control_receiver),
                        }),
                    }
                }
                Err(err) => {
                    let _ = command.response.send(Err(tuic_single_flight_error(err)));
                    TuicBuildCompletion {
                        key: command.key,
                        owner: None,
                    }
                }
            }
        }
        Err(error) => {
            metrics
                .cumulative_build_failures
                .fetch_add(1, Ordering::Relaxed);
            command
                .builder
                .publish_failed(PhysicalOwnerFailure::new(error.class, error.operation));
            let _ = command.response.send(Err(error.detail));
            time::sleep(resources.retry_cooldown()).await;
            let _ = command.cell.prepare_retry();
            TuicBuildCompletion {
                key: command.key,
                owner: None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfinished_registry_drop_closes_cells_and_marks_shutdown_incomplete() {
        let metrics = Arc::new(TuicOwnerRegistryMetrics::default());
        metrics.owner_opened();
        let index = Arc::new(Mutex::new(TuicOwnerIndex::new()));
        let cell = Arc::new(TuicOwnerCell::new());
        index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cells
            .insert(
                TuicOwnerKey {
                    generation: OwnerGeneration::new(70),
                    digest: [0_u8; 32],
                },
                Arc::clone(&cell),
            );

        drop(TuicRegistryOwnershipReconciler::new(
            Arc::clone(&metrics),
            Arc::clone(&index),
        ));

        let index = index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        assert!(index.draining);
        assert!(index.cells.is_empty());
        assert_eq!(
            cell.snapshot().state,
            dae_runtime_control::PhysicalOwnerState::Closed
        );
        assert_eq!(metrics.active_owners.load(Ordering::Acquire), 0);
        assert!(metrics.shutdown_timed_out.load(Ordering::Acquire));
    }
}
