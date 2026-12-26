use super::*;

pub(super) async fn run_anytls_owner_registry(
    mut receiver: mpsc::Receiver<AnyTlsOwnerCommand>,
    index: Arc<Mutex<AnyTlsOwnerIndex>>,
    resources: AnyTlsOwnerResourceProfile,
    metrics: Arc<AnyTlsOwnerMetrics>,
    stop: SharedResidentStopSignal,
) {
    let (events, mut event_receiver) = mpsc::channel(resources.command_queue_depth().max(1));
    let mut tasks = JoinSet::<AnyTlsPhysicalCompletion>::new();
    let physical_stop = ResidentStopSignal::shared();
    let mut stop_listener = stop.listener();
    loop {
        tokio::select! {
            biased;
            _ = stop_listener.cancelled() => break,
            event = event_receiver.recv() => {
                if let Some(event) = event {
                    apply_anytls_physical_event(event, &index, resources, &metrics);
                }
            }
            completion = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Ok(completion)) = completion {
                    remove_anytls_physical(completion, &index, &metrics);
                }
            }
            command = receiver.recv() => match command {
                Some(AnyTlsOwnerCommand::Acquire(command)) => {
                    admit_anytls_acquire(
                        command,
                        &index,
                        &mut tasks,
                        &events,
                        resources,
                        &metrics,
                        &physical_stop,
                    );
                }
                None => break,
            },
        }
    }
    index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .draining = true;
    receiver.close();
    // Physical tasks may be blocked in TLS, a heartbeat, or a full event queue.
    // Cancelling their scope releases sockets even when no command can be read.
    physical_stop.store(true, Ordering::Release);
    let drain = async {
        while let Some(completion) = tasks.join_next().await {
            if let Ok(completion) = completion {
                remove_anytls_physical(completion, &index, &metrics);
            }
        }
    };
    if time::timeout(RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE, drain)
        .await
        .is_err()
    {
        metrics.shutdown_timed_out.store(true, Ordering::Relaxed);
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .pools
        .clear();
    metrics.idle_physical.store(0, Ordering::Relaxed);
    metrics.active_builds.store(0, Ordering::Relaxed);
}

fn admit_anytls_acquire(
    command: AnyTlsAcquireCommand,
    index: &Arc<Mutex<AnyTlsOwnerIndex>>,
    tasks: &mut JoinSet<AnyTlsPhysicalCompletion>,
    events: &mpsc::Sender<AnyTlsPhysicalEvent>,
    resources: AnyTlsOwnerResourceProfile,
    metrics: &Arc<AnyTlsOwnerMetrics>,
    stop: &SharedResidentStopSignal,
) {
    let mut index_guard = index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if index_guard.draining {
        let _ = command.response.send(Err(AnyTlsAcquireFailure::Terminal(
            "AnyTLS owner registry is draining".to_owned(),
        )));
        return;
    }
    if let Some((instance_id, sender)) = index_guard.pools.get(&command.key).and_then(|pool| {
        pool.physical.iter().find_map(|(instance_id, slot)| {
            (slot.state == AnyTlsPhysicalState::Idle).then(|| (*instance_id, slot.sender.clone()))
        })
    }) {
        if let Some(slot) = index_guard
            .pools
            .get_mut(&command.key)
            .and_then(|pool| pool.physical.get_mut(&instance_id))
        {
            slot.state = AnyTlsPhysicalState::Active;
        }
        metrics.idle_closed();
        metrics.cumulative_reuses.fetch_add(1, Ordering::Relaxed);
        drop(index_guard);
        if let Err(error) = sender.try_send(AnyTlsPhysicalCommand::Open {
            target: command.target,
            initial_payload: command.initial_payload,
            deadline: command.deadline,
            response: command.response,
        }) && let AnyTlsPhysicalCommand::Open { response, .. } = error.into_inner()
        {
            let _ = response.send(Err(AnyTlsAcquireFailure::Retry(
                "AnyTLS idle session command channel closed".to_owned(),
            )));
        }
        return;
    }

    let is_new_key = !index_guard.pools.contains_key(&command.key);
    if is_new_key && index_guard.pools.len() >= resources.owner_limit() {
        metrics
            .owner_limit_rejections
            .fetch_add(1, Ordering::Relaxed);
        let _ = command
            .response
            .send(Err(AnyTlsAcquireFailure::Terminal(format!(
                "AnyTLS owner key budget is full ({})",
                resources.owner_limit()
            ))));
        return;
    }
    let key_physical = index_guard
        .pools
        .get(&command.key)
        .map_or(0, |pool| pool.physical.len());
    if index_guard.physical_count() >= resources.physical_session_limit()
        || key_physical >= resources.physical_sessions_per_owner()
    {
        metrics
            .physical_limit_rejections
            .fetch_add(1, Ordering::Relaxed);
        let _ = command
            .response
            .send(Err(AnyTlsAcquireFailure::Terminal(format!(
                "AnyTLS physical session budget is full ({})",
                resources.physical_session_limit()
            ))));
        return;
    }

    let instance_id = index_guard.allocate_instance_id();
    let (sender, physical_receiver) =
        mpsc::channel(resources.physical_control_queue_depth().max(1));
    let initial_padding_scheme = {
        let pool = index_guard.pools.entry(command.key).or_default();
        pool.physical.insert(
            instance_id,
            AnyTlsPhysicalSlot {
                state: AnyTlsPhysicalState::Building,
                sender,
            },
        );
        pool.padding_scheme.clone()
    };
    drop(index_guard);
    metrics.cumulative_builds.fetch_add(1, Ordering::Relaxed);
    metrics.active_builds.fetch_add(1, Ordering::Relaxed);
    let events = events.clone();
    let metrics = Arc::clone(metrics);
    let completion_key = command.key;
    let stop = Arc::clone(stop);
    tasks.spawn(async move {
        run_until_resident_stop(
            &stop,
            run_anytls_physical(
                command,
                instance_id,
                initial_padding_scheme,
                physical_receiver,
                events,
                resources,
                metrics,
            ),
        )
        .await;
        AnyTlsPhysicalCompletion {
            key: completion_key,
            instance_id,
        }
    });
}

fn apply_anytls_physical_event(
    event: AnyTlsPhysicalEvent,
    index: &Arc<Mutex<AnyTlsOwnerIndex>>,
    resources: AnyTlsOwnerResourceProfile,
    metrics: &AnyTlsOwnerMetrics,
) {
    let (key, instance_id, state) = match event {
        AnyTlsPhysicalEvent::Active { key, instance_id } => {
            (key, instance_id, AnyTlsPhysicalState::Active)
        }
        AnyTlsPhysicalEvent::Idle { key, instance_id } => {
            (key, instance_id, AnyTlsPhysicalState::Idle)
        }
        AnyTlsPhysicalEvent::PaddingUpdated {
            key,
            instance_id,
            scheme,
        } => {
            let mut index = index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(pool) = index.pools.get_mut(&key)
                && pool.physical.contains_key(&instance_id)
            {
                pool.padding_scheme = scheme;
                metrics
                    .cumulative_padding_updates
                    .fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
    };
    let mut index = index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(pool) = index.pools.get_mut(&key) else {
        return;
    };
    let previous = pool.physical.get(&instance_id).map(|slot| slot.state);
    if let Some(slot) = pool.physical.get_mut(&instance_id) {
        slot.state = state;
    }
    if previous == Some(AnyTlsPhysicalState::Idle) && state != AnyTlsPhysicalState::Idle {
        metrics.idle_closed();
    }
    if state == AnyTlsPhysicalState::Idle && previous != Some(AnyTlsPhysicalState::Idle) {
        let idle_count = pool
            .physical
            .values()
            .filter(|slot| slot.state == AnyTlsPhysicalState::Idle)
            .count();
        metrics.idle_opened();
        if idle_count > resources.idle_session_limit()
            && let Some(slot) = pool.physical.get(&instance_id)
        {
            let _ = slot.sender.try_send(AnyTlsPhysicalCommand::Close);
        }
    }
}

fn remove_anytls_physical(
    completion: AnyTlsPhysicalCompletion,
    index: &Arc<Mutex<AnyTlsOwnerIndex>>,
    metrics: &AnyTlsOwnerMetrics,
) {
    let mut index = index
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(pool) = index.pools.get_mut(&completion.key)
        && pool
            .physical
            .remove(&completion.instance_id)
            .is_some_and(|slot| slot.state == AnyTlsPhysicalState::Idle)
    {
        metrics.idle_closed();
    }
}
