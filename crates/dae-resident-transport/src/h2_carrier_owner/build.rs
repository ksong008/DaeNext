use super::*;

pub(super) fn spawn_h2_carrier_build(
    owner: &Arc<H2CarrierGenerationOwner>,
    manager: &Arc<H2CarrierManager>,
    binding: ResidentProxyBinding,
    deadline: AbsoluteDeadline,
    physical: H2PhysicalPermit,
    key_pin: OwnerKeyPin,
) -> Result<(u64, tokio::sync::oneshot::Sender<()>), String> {
    let mut builds = owner
        .builds
        .lock()
        .map_err(|_| "HTTP/2 carrier build inventory lock poisoned".to_owned())?;
    if owner.closing.load(Ordering::Acquire) {
        return Err(format!(
            "HTTP/2 carrier generation {} is closing",
            owner.generation.get()
        ));
    }
    let build_id = loop {
        let candidate = owner.next_build_id.fetch_add(1, Ordering::Relaxed);
        if candidate != 0 && !builds.contains_key(&candidate) {
            break candidate;
        }
    };
    owner.metrics.active_builds.fetch_add(1, Ordering::Relaxed);
    owner
        .metrics
        .cumulative_builds
        .fetch_add(1, Ordering::Relaxed);
    let guard = H2BuildMetricGuard {
        key_pin,
        owner: Arc::clone(owner),
        build_id,
    };
    let build_owner = Arc::clone(owner);
    let build_manager = Arc::clone(manager);
    let (start, start_rx) = tokio::sync::oneshot::channel();
    let task = owner.runtime.spawn(async move {
        let guard = guard;
        if start_rx.await.is_err() {
            return;
        }
        complete_h2_carrier_build(
            build_owner,
            build_manager,
            binding,
            deadline,
            physical,
            &guard,
        )
        .await;
    });
    builds.insert(build_id, task.abort_handle());
    Ok((build_id, start))
}

pub(super) fn abort_h2_build(owner: &H2CarrierGenerationOwner, build_id: u64) {
    let abort = cleanup_lock(&owner.builds).remove(&build_id);
    if let Some(abort) = abort {
        abort.abort();
    }
}

async fn complete_h2_carrier_build(
    owner: Arc<H2CarrierGenerationOwner>,
    manager: Arc<H2CarrierManager>,
    binding: ResidentProxyBinding,
    deadline: AbsoluteDeadline,
    physical: H2PhysicalPermit,
    guard: &H2BuildMetricGuard,
) {
    let build_id = guard.build_id;
    let result = build_h2_carrier(
        &owner,
        &manager,
        &binding,
        deadline,
        physical,
        &guard.key_pin,
    )
    .await;
    let mut state = manager.state.lock().await;
    if state.opening_build != Some(build_id) {
        drop(state);
        if let Ok((instance_id, _, _, _, _, _)) = result {
            abort_h2_driver(&owner, instance_id);
        }
        manager.changed.notify_waiters();
        return;
    }
    state.opening_build = None;
    match result {
        Ok((
            instance_id,
            sender,
            pending_open_admission,
            request_gate,
            tls_underlay,
            driver_start,
        )) if !owner.closing.load(Ordering::Acquire) => {
            state.instance_id = instance_id;
            state.instance_acquisitions = 0;
            state.sender = Some(sender);
            state.pending_open_admission = Some(pending_open_admission);
            state.request_gate = Some(request_gate);
            state.tls_underlay = tls_underlay;
            state.last_failure = None;
            let _ = driver_start.send(());
        }
        Ok((instance_id, _, _, _, _, _)) => {
            abort_h2_driver(&owner, instance_id);
            state.failure_revision = state.failure_revision.wrapping_add(1).max(1);
            state.last_failure = Some(format!(
                "HTTP/2 carrier generation {} is closing",
                owner.generation.get()
            ));
        }
        Err(error) => {
            owner
                .metrics
                .cumulative_build_failures
                .fetch_add(1, Ordering::Relaxed);
            state.failure_revision = state.failure_revision.wrapping_add(1).max(1);
            state.last_failure = Some(error);
        }
    }
    drop(state);
    manager.changed.notify_waiters();
}

async fn build_h2_carrier(
    owner: &Arc<H2CarrierGenerationOwner>,
    manager: &Arc<H2CarrierManager>,
    binding: &ResidentProxyBinding,
    deadline: AbsoluteDeadline,
    physical: H2PhysicalPermit,
    key_pin: &OwnerKeyPin,
) -> Result<
    (
        u64,
        h2::client::SendRequest<Bytes>,
        Arc<tokio::sync::Semaphore>,
        Arc<tokio::sync::Semaphore>,
        &'static str,
        tokio::sync::oneshot::Sender<()>,
    ),
    String,
> {
    let proxy = binding.plan();
    let execution = proxy.execution_plan();
    let cleartext_grpc = execution.wrapper == ResidentStreamWrapperPlan::Grpc
        && execution.security == ResidentSecurityUnderlayPlan::None;
    let (client, tls_underlay) = if cleartext_grpc {
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| "HTTP/2 carrier connect deadline elapsed".to_owned())?;
        let stream = time::timeout(
            remaining,
            open_proxy_tcp_stream_with_binding(binding, proxy.mptcp),
        )
        .await
        .map_err(|_| "HTTP/2 carrier connect deadline elapsed".to_owned())??;
        (H2CarrierIo::Plain(stream), "plain-h2c")
    } else {
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| "HTTP/2 carrier TLS deadline elapsed".to_owned())?;
        let client = time::timeout(
            remaining,
            open_async_resident_tls_client_with_binding(binding, proxy.mptcp),
        )
        .await
        .map_err(|_| "HTTP/2 carrier TLS deadline elapsed".to_owned())??;
        let alpn = client.negotiated_alpn();
        // Xray's authenticated REALITY listener may serve gRPC without ALPN.
        let reality_grpc = execution.wrapper == ResidentStreamWrapperPlan::Grpc
            && matches!(
                execution.security,
                ResidentSecurityUnderlayPlan::RealityBoring
                    | ResidentSecurityUnderlayPlan::RealityFingerprint
            );
        if !(alpn == Some(b"h2") || (alpn.is_none() && reality_grpc)) {
            return Err(format!(
                "HTTP/2 carrier negotiated unsupported ALPN {}",
                alpn.map(|alpn| String::from_utf8_lossy(alpn).into_owned())
                    .unwrap_or_else(|| "<none>".to_owned())
            ));
        }
        let tls_underlay = async_resident_tls_underlay_name(&client);
        (H2CarrierIo::Tls(Box::new(client)), tls_underlay)
    };
    let remaining = deadline
        .remaining_at(Instant::now())
        .ok_or_else(|| "HTTP/2 carrier handshake deadline elapsed".to_owned())?;
    let mut h2_builder = h2::client::Builder::new();
    h2_builder
        .initial_window_size(owner.resources.stream_receive_window_bytes())
        .initial_connection_window_size(owner.resources.connection_receive_window_bytes());
    let (sender, connection) = time::timeout(remaining, h2_builder.handshake(client))
        .await
        .map_err(|_| "HTTP/2 carrier handshake deadline elapsed".to_owned())?
        .map_err(|error| format!("HTTP/2 carrier client handshake: {error}"))?;
    let pending_open_admission = Arc::new(tokio::sync::Semaphore::new(
        owner.resources.pending_open_limit(),
    ));
    let request_gate = Arc::new(tokio::sync::Semaphore::new(1));
    let mut drivers = owner
        .drivers
        .lock()
        .map_err(|_| "HTTP/2 carrier driver inventory lock poisoned".to_owned())?;
    if owner.closing.load(Ordering::Acquire) {
        return Err("HTTP/2 carrier owner closed during handshake".to_owned());
    }
    let instance_id = loop {
        let candidate = owner.next_instance_id.fetch_add(1, Ordering::Relaxed);
        if candidate != 0 && !drivers.contains_key(&candidate) {
            break candidate;
        }
    };
    owner.metrics.physical_opened();
    let physical_guard = H2PhysicalMetricGuard {
        metrics: Arc::clone(&owner.metrics),
    };
    let completion_owner = Arc::clone(owner);
    let completion_manager = Arc::clone(manager);
    let inventory_guard = H2DriverInventoryGuard {
        _key_pin: key_pin.clone(),
        owner: Arc::clone(owner),
        instance_id,
    };
    let (driver_start, driver_start_rx) = tokio::sync::oneshot::channel();
    let driver = tokio::spawn(async move {
        let _inventory_guard = inventory_guard;
        let _physical = physical;
        let _physical_guard = physical_guard;
        if driver_start_rx.await.is_err() {
            return;
        }
        let _ = connection.await;
        let mut state = completion_manager.state.lock().await;
        if state.instance_id == instance_id {
            state.sender = None;
            state.pending_open_admission = None;
            state.request_gate = None;
            state.instance_acquisitions = 0;
        }
        drop(state);
        completion_manager.changed.notify_waiters();
        drop(completion_owner);
    });
    drivers.insert(instance_id, driver.abort_handle());
    Ok((
        instance_id,
        sender,
        pending_open_admission,
        request_gate,
        tls_underlay,
        driver_start,
    ))
}

fn abort_h2_driver(owner: &H2CarrierGenerationOwner, instance_id: u64) {
    let abort = cleanup_lock(&owner.drivers).remove(&instance_id);
    if let Some(abort) = abort {
        abort.abort();
    }
}
