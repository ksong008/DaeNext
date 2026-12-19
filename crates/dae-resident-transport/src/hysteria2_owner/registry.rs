use super::*;

struct Hysteria2RegistryOwnershipReconciler {
    metrics: Arc<Hysteria2OwnerRegistryMetrics>,
    index: Arc<Mutex<Hysteria2OwnerIndex>>,
    shutdown_finished: bool,
}

impl Hysteria2RegistryOwnershipReconciler {
    fn new(
        metrics: Arc<Hysteria2OwnerRegistryMetrics>,
        index: Arc<Mutex<Hysteria2OwnerIndex>>,
    ) -> Self {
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

impl Drop for Hysteria2RegistryOwnershipReconciler {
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

struct Hysteria2EndpointDrainGuard {
    metrics: Arc<Hysteria2OwnerRegistryMetrics>,
    requested: usize,
    finished: bool,
}

impl Hysteria2EndpointDrainGuard {
    fn new(metrics: Arc<Hysteria2OwnerRegistryMetrics>, requested: usize) -> Self {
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

impl Drop for Hysteria2EndpointDrainGuard {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.metrics
            .endpoint_drain_timed_out
            .store(self.requested, Ordering::Release);
        self.metrics
            .endpoint_drain_idle_completed
            .store(0, Ordering::Release);
        self.metrics
            .endpoint_drain_forced_released
            .store(0, Ordering::Release);
        self.metrics
            .shutdown_timed_out
            .store(true, Ordering::Release);
    }
}

fn remove_quiescent_owner_cell(
    index: &Arc<Mutex<Hysteria2OwnerIndex>>,
    key: Hysteria2OwnerKey,
    expected_cell: &Arc<Hysteria2OwnerCell>,
    expected_revision: u64,
) -> bool {
    let mut index = index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let removable = index.cells.get(&key).is_some_and(|cell| {
        if !Arc::ptr_eq(cell, expected_cell) {
            return false;
        }
        let snapshot = cell.snapshot();
        snapshot.state == PhysicalOwnerState::Closed && snapshot.revision == expected_revision
    });
    if removable {
        index.cells.remove(&key);
    }
    removable
}

pub(super) fn record_quiescent_owner_cell_removal(
    index: &Arc<Mutex<Hysteria2OwnerIndex>>,
    metrics: &Hysteria2OwnerRegistryMetrics,
    key: Hysteria2OwnerKey,
    expected_cell: &Arc<Hysteria2OwnerCell>,
    expected_revision: u64,
) {
    let counter = if remove_quiescent_owner_cell(index, key, expected_cell, expected_revision) {
        &metrics.failed_cell_evictions
    } else {
        &metrics.failed_cell_removal_misses
    };
    counter.fetch_add(1, Ordering::Relaxed);
}

pub(super) async fn run_hysteria2_owner_registry(
    _generation: OwnerGeneration,
    mut receiver: mpsc::Receiver<Hysteria2OwnerCommand>,
    index: Arc<Mutex<Hysteria2OwnerIndex>>,
    cancellation: OwnerCancellationSignal,
    resources: Hysteria2OwnerResourceProfile,
    metrics: Arc<Hysteria2OwnerRegistryMetrics>,
    stop: SharedResidentStopSignal,
) {
    let session_cache = Some(dae_outbound_quic::boring_quic::new_boring_quic_session_cache());
    let mut ownership_reconciler =
        Hysteria2RegistryOwnershipReconciler::new(Arc::clone(&metrics), Arc::clone(&index));
    let mut tasks = JoinSet::new();
    let mut retirements = JoinSet::new();
    let mut owners = HashMap::<Hysteria2OwnerKey, Hysteria2OwnedTransport>::new();
    let mut stop_listener = stop.listener();
    loop {
        tokio::select! {
            biased;
            _ = stop_listener.cancelled() => break,
            command = receiver.recv() => match command {
                Some(Hysteria2OwnerCommand::Build(command)) => {
                    let metrics = Arc::clone(&metrics);
                    let cancellation = cancellation.clone();
                    let session_cache = session_cache.clone();
                    tasks.spawn(async move {
                        Hysteria2RegistryTaskCompletion::Build(
                            run_hysteria2_owner_build(
                                command,
                                resources,
                                metrics,
                                cancellation,
                                session_cache,
                            )
                            .await,
                        )
                    });
                }
                None => break,
            },
            completion = tasks.join_next(), if !tasks.is_empty() => {
                match completion {
                    Some(Ok(Hysteria2RegistryTaskCompletion::Build(completion))) => {
                        if let Some(owner) = completion.owner {
                            let connection = owner.shared.connection.clone();
                            let instance_id = owner.shared.instance_id;
                            let udp_sessions = Arc::clone(&owner.shared.udp_sessions);
                            let reader_metrics = Arc::clone(&metrics);
                            let previous = owners.insert(completion.key, owner);
                            metrics.owner_opened();
                            if let Some(previous) = previous {
                                enqueue_hysteria2_retirement(
                                    &mut retirements,
                                    previous,
                                    Arc::clone(&metrics),
                                    resources.owner_limit(),
                                    &stop,
                                )
                                .await;
                            }
                            tasks.spawn(async move {
                                Hysteria2RegistryTaskCompletion::Transport(
                                    run_hysteria2_transport_reader(
                                        completion.key,
                                        instance_id,
                                        connection,
                                        udp_sessions,
                                        reader_metrics,
                                    )
                                    .await,
                                )
                            });
                        }
                        if let Some(quiescent_cell) = completion.quiescent_cell {
                            record_quiescent_owner_cell_removal(
                                &index,
                                &metrics,
                                completion.key,
                                &quiescent_cell.cell,
                                quiescent_cell.revision,
                            );
                        }
                    }
                    Some(Ok(Hysteria2RegistryTaskCompletion::Transport(
                        Hysteria2TransportEvent::Closed { key, instance_id },
                    ))) => {
                        let is_current = owners
                            .get(&key)
                            .is_some_and(|owner| owner.shared.instance_id == instance_id);
                        if is_current
                            && let Some(owner) = owners.remove(&key)
                        {
                            {
                                let mut index = index.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                                if index
                                    .cells
                                    .get(&key)
                                    .is_some_and(|cell| Arc::ptr_eq(cell, &owner.cell))
                                {
                                    index.cells.remove(&key);
                                }
                            }
                            enqueue_hysteria2_retirement(
                                &mut retirements,
                                owner,
                                Arc::clone(&metrics),
                                resources.owner_limit(),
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
    let drain_guard = Hysteria2EndpointDrainGuard::new(Arc::clone(&metrics), endpoints.len());
    let deadline = time::Instant::now() + RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE;
    let report = shutdown_quic_endpoints_until(endpoints, deadline).await;
    drain_guard.finish(report);
    if let Some(session_cache) = session_cache {
        let _ = session_cache.clear();
    }
    ownership_reconciler.finish_shutdown();
}

async fn enqueue_hysteria2_retirement(
    retirements: &mut JoinSet<()>,
    owner: Hysteria2OwnedTransport,
    metrics: Arc<Hysteria2OwnerRegistryMetrics>,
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

async fn run_hysteria2_transport_reader(
    key: Hysteria2OwnerKey,
    instance_id: u64,
    connection: quinn::Connection,
    udp_sessions: Arc<Hysteria2UdpSessionManager>,
    metrics: Arc<Hysteria2OwnerRegistryMetrics>,
) -> Hysteria2TransportEvent {
    while let Ok(datagram) = connection.read_datagram().await {
        match decode_hysteria2_udp_message(&datagram) {
            Ok(message) => udp_sessions.dispatch(message),
            Err(_) => {
                metrics
                    .malformed_udp_datagrams
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    Hysteria2TransportEvent::Closed { key, instance_id }
}

async fn run_hysteria2_owner_build(
    command: Hysteria2BuildCommand,
    resources: Hysteria2OwnerResourceProfile,
    metrics: Arc<Hysteria2OwnerRegistryMetrics>,
    cancellation: OwnerCancellationSignal,
    session_cache: Option<dae_outbound_quic::boring_quic::BoringQuicSessionCache>,
) -> Hysteria2BuildCompletion {
    metrics.cumulative_builds.fetch_add(1, Ordering::Relaxed);
    let result = build_hysteria2_transport(
        command.key,
        command.binding,
        command.caller,
        command.deadline,
        Arc::clone(&metrics),
        resources,
        cancellation,
        session_cache,
    )
    .await;
    match result {
        Ok((transport, auth_session)) => {
            let owner = command.builder.publish_ready(transport);
            match owner {
                Ok(shared) => {
                    let _ = command.response.send(Ok(Arc::clone(&shared)));
                    Hysteria2BuildCompletion {
                        key: command.key,
                        owner: Some(Hysteria2OwnedTransport {
                            shared,
                            cell: Arc::clone(&command.cell),
                            _auth_session: auth_session,
                        }),
                        quiescent_cell: None,
                    }
                }
                Err(err) => {
                    let _ = command.response.send(Err(single_flight_error(err)));
                    Hysteria2BuildCompletion {
                        key: command.key,
                        owner: None,
                        quiescent_cell: None,
                    }
                }
            }
        }
        Err(mut error) => {
            metrics
                .cumulative_build_failures
                .fetch_add(1, Ordering::Relaxed);
            publish_hysteria2_owner_build_failure(command.builder, command.response, &error);
            if let Some(endpoint) = error.cleanup_endpoint.take()
                && !wait_quic_endpoint_idle_after_close(&endpoint).await
            {
                metrics
                    .failure_cleanup_timeouts
                    .fetch_add(1, Ordering::Relaxed);
            }
            time::sleep(resources.retry_cooldown()).await;
            let quiescent_cell =
                command
                    .cell
                    .prepare_retry()
                    .ok()
                    .map(|snapshot| Hysteria2QuiescentOwnerCell {
                        cell: Arc::clone(&command.cell),
                        revision: snapshot.revision,
                    });
            Hysteria2BuildCompletion {
                key: command.key,
                owner: None,
                quiescent_cell,
            }
        }
    }
}

fn publish_hysteria2_owner_build_failure(
    builder: SingleFlightBuilder<Hysteria2SharedTransport>,
    response: oneshot::Sender<Result<Arc<Hysteria2SharedTransport>, String>>,
    error: &Hysteria2OwnerBuildError,
) {
    builder.publish_failed(PhysicalOwnerFailure::new(error.class, error.operation));
    let _ = response.send(Err(error.detail.clone()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfinished_registry_drop_closes_cells_and_marks_shutdown_incomplete() {
        let metrics = Arc::new(Hysteria2OwnerRegistryMetrics::default());
        metrics.owner_opened();
        let index = Arc::new(Mutex::new(Hysteria2OwnerIndex::new()));
        let cell = Arc::new(Hysteria2OwnerCell::new());
        index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cells
            .insert(
                Hysteria2OwnerKey::fixture(30, b"cancelled-registry"),
                Arc::clone(&cell),
            );

        drop(Hysteria2RegistryOwnershipReconciler::new(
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

    fn quiescent_failed_cell() -> (Arc<Hysteria2OwnerCell>, u64) {
        let cell = Arc::new(Hysteria2OwnerCell::new());
        let cancellation = OwnerCancellationSignal::new();
        let deadline =
            AbsoluteDeadline::from_now(Instant::now(), std::time::Duration::from_secs(1));
        let SingleFlightDecision::Build(builder) = cell
            .begin_or_observe(deadline, &cancellation)
            .expect("fresh cell must elect one builder")
        else {
            panic!("fresh cell did not elect a builder");
        };
        builder.publish_failed(PhysicalOwnerFailure::new(
            OwnerFailureClass::Connect,
            "hysteria2-test-connect",
        ));
        let snapshot = cell
            .prepare_retry()
            .expect("failed cell must become quiescent after cooldown");
        (cell, snapshot.revision)
    }

    #[test]
    fn owner_budget_counts_paired_stream_and_datagram_cells_once() {
        let mut index = Hysteria2OwnerIndex::new();
        let stream = Hysteria2OwnerKey::fixture(1, b"first");
        let datagram = Hysteria2OwnerKey {
            datagram_only: true,
            ..stream
        };
        let other = Hysteria2OwnerKey::fixture(1, b"second");

        for (first, second) in [(stream, datagram), (datagram, stream)] {
            index
                .cells
                .insert(first, Arc::new(Hysteria2OwnerCell::new()));
            assert!(index.admits_new_cell(second, 1));
            index
                .cells
                .insert(second, Arc::new(Hysteria2OwnerCell::new()));
            assert_eq!(index.binding_count(), 1);
            assert!(!index.admits_new_cell(other, 1));

            index.cells.remove(&first);
            assert!(!index.admits_new_cell(other, 1));
            index.cells.remove(&second);
            assert!(index.admits_new_cell(other, 1));
        }
    }

    #[test]
    fn quiescent_failed_cells_release_registered_key_capacity() {
        let index = Arc::new(Mutex::new(Hysteria2OwnerIndex::new()));
        let metrics = Hysteria2OwnerRegistryMetrics::default();
        let churn =
            Hysteria2OwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory)
                .owner_limit()
                .saturating_mul(3);

        for sequence in 0..churn {
            let key = Hysteria2OwnerKey::fixture(31, &sequence.to_be_bytes());
            let (cell, revision) = quiescent_failed_cell();
            {
                let mut guard = index
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                assert!(guard.cells.len() < 2);
                guard.cells.insert(key, Arc::clone(&cell));
            }
            record_quiescent_owner_cell_removal(&index, &metrics, key, &cell, revision);
        }

        assert!(
            index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .cells
                .is_empty()
        );
        assert_eq!(
            metrics.failed_cell_evictions.load(Ordering::Relaxed),
            churn as u64
        );
        assert_eq!(
            metrics.failed_cell_removal_misses.load(Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn quiescent_cell_removal_cannot_delete_a_concurrent_rebuild() {
        let index = Arc::new(Mutex::new(Hysteria2OwnerIndex::new()));
        let metrics = Hysteria2OwnerRegistryMetrics::default();
        let key = Hysteria2OwnerKey::fixture(32, b"same-key");
        let (cell, old_revision) = quiescent_failed_cell();
        index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cells
            .insert(key, Arc::clone(&cell));
        let cancellation = OwnerCancellationSignal::new();
        let deadline =
            AbsoluteDeadline::from_now(Instant::now(), std::time::Duration::from_secs(1));
        let SingleFlightDecision::Build(builder) = cell
            .begin_or_observe(deadline, &cancellation)
            .expect("quiescent cell must allow a rebuild")
        else {
            panic!("quiescent cell did not elect a rebuild");
        };

        record_quiescent_owner_cell_removal(&index, &metrics, key, &cell, old_revision);

        assert!(
            index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .cells
                .get(&key)
                .is_some_and(|current| Arc::ptr_eq(current, &cell))
        );
        assert_eq!(
            metrics.failed_cell_removal_misses.load(Ordering::Relaxed),
            1
        );
        builder.publish_failed(PhysicalOwnerFailure::new(
            OwnerFailureClass::Connect,
            "hysteria2-test-rebuild",
        ));
    }

    #[test]
    fn quiescent_cell_removal_cannot_delete_a_replacement_cell() {
        let index = Arc::new(Mutex::new(Hysteria2OwnerIndex::new()));
        let metrics = Hysteria2OwnerRegistryMetrics::default();
        let key = Hysteria2OwnerKey::fixture(33, b"replacement-key");
        let (old_cell, old_revision) = quiescent_failed_cell();
        let replacement = Arc::new(Hysteria2OwnerCell::new());
        index
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .cells
            .insert(key, Arc::clone(&replacement));

        record_quiescent_owner_cell_removal(&index, &metrics, key, &old_cell, old_revision);

        assert!(
            index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .cells
                .get(&key)
                .is_some_and(|current| Arc::ptr_eq(current, &replacement))
        );
        assert_eq!(
            metrics.failed_cell_removal_misses.load(Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn owner_build_failure_is_published_synchronously_before_cleanup() {
        let cell = Hysteria2OwnerCell::new();
        let cancellation = OwnerCancellationSignal::new();
        let deadline =
            AbsoluteDeadline::from_now(Instant::now(), std::time::Duration::from_secs(1));
        let SingleFlightDecision::Build(builder) = cell
            .begin_or_observe(deadline, &cancellation)
            .expect("fresh cell must elect one builder")
        else {
            panic!("fresh cell did not elect a builder");
        };
        let (response, mut receiver) = oneshot::channel();
        let error = Hysteria2OwnerBuildError::new(
            OwnerFailureClass::Authentication,
            "hysteria2-owner-auth",
            "Hysteria2 owner authentication exchange failed",
        );

        publish_hysteria2_owner_build_failure(builder, response, &error);

        let visible_result = receiver
            .try_recv()
            .expect("elected caller must be notified synchronously");
        let visible_error = match visible_result {
            Ok(_) => panic!("build failure unexpectedly published a ready owner"),
            Err(error) => error,
        };
        assert_eq!(visible_error, error.detail);
        let snapshot = cell.snapshot();
        assert_eq!(
            snapshot.state,
            dae_runtime_control::PhysicalOwnerState::Failed
        );
        assert_eq!(snapshot.failure.unwrap().operation, "hysteria2-owner-auth");
    }
}
