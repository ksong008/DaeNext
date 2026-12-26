use super::*;

pub(super) fn spawn_meek_transport_build(
    owner: &Arc<MeekTransportGenerationOwner>,
    binding: ResidentProxyBinding,
    deadline: AbsoluteDeadline,
    slot: MeekPhysicalSlot,
) -> Result<tokio::sync::oneshot::Receiver<Result<MeekPhysicalConnection, String>>, String> {
    let mut builds = owner
        .builds
        .lock()
        .map_err(|_| "Meek transport build inventory lock poisoned".to_owned())?;
    if owner.closing.load(Ordering::Acquire) {
        return Err(format!(
            "Meek transport generation {} is closing",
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
    let guard = MeekBuildGuard {
        _key_pin: slot.key_pin.clone(),
        owner: Arc::clone(owner),
        build_id,
    };
    let build_owner = Arc::clone(owner);
    let (result_sender, result_receiver) = tokio::sync::oneshot::channel();
    let (start_sender, start_receiver) = tokio::sync::oneshot::channel();
    let task = owner.runtime.spawn(async move {
        let _guard = guard;
        if start_receiver.await.is_err() {
            return;
        }
        let result = build_meek_transport(&build_owner, &binding, deadline, slot).await;
        if result.is_err() {
            build_owner
                .metrics
                .cumulative_build_failures
                .fetch_add(1, Ordering::Relaxed);
        }
        let _ = result_sender.send(result);
    });
    builds.insert(build_id, task.abort_handle());
    if start_sender.send(()).is_err() {
        task.abort();
        return Err("Meek transport build stopped before startup".to_owned());
    }
    Ok(result_receiver)
}

pub(super) async fn build_meek_transport(
    owner: &Arc<MeekTransportGenerationOwner>,
    binding: &ResidentProxyBinding,
    deadline: AbsoluteDeadline,
    slot: MeekPhysicalSlot,
) -> Result<MeekPhysicalConnection, String> {
    let proxy = binding.plan();
    let remaining = deadline
        .remaining_at(Instant::now())
        .ok_or_else(|| "Meek transport TLS deadline elapsed".to_owned())?;
    let client = time::timeout(
        remaining,
        open_async_resident_tls_client_with_binding(binding, proxy.mptcp),
    )
    .await
    .map_err(|_| "Meek transport TLS deadline elapsed".to_owned())??;
    match client.negotiated_alpn() {
        None | Some(b"http/1.1") => {}
        Some(protocol) => {
            return Err(format!(
                "Meek HTTP/1.1 transport negotiated unsupported ALPN {}",
                String::from_utf8_lossy(protocol)
            ));
        }
    }
    owner.metrics.physical_opened();
    Ok(MeekPhysicalConnection {
        client,
        _slot: slot,
        metrics: Arc::clone(&owner.metrics),
    })
}
