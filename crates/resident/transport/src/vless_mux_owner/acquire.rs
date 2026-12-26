use super::*;

pub async fn acquire_vless_mux_logical_stream(
    binding: ResidentProxyBinding,
    target: String,
    deadline: AbsoluteDeadline,
) -> Result<VlessMuxLogicalStream, String> {
    acquire_vless_mux_session(binding, target, deadline, None).await
}

pub async fn acquire_vless_mux_datagram_stream(
    binding: ResidentProxyBinding,
    target: std::net::SocketAddr,
    first_datagram: Bytes,
    deadline: AbsoluteDeadline,
) -> Result<VlessMuxLogicalStream, String> {
    if !binding.plan().requires_vless_xudp_owner() || first_datagram.len() > MUX_MAX_DATAGRAM_BYTES
    {
        return Err("VLESS mux owner rejected the XUDP session configuration".to_owned());
    }
    acquire_vless_mux_session(binding, target.to_string(), deadline, Some(first_datagram)).await
}

async fn acquire_vless_mux_session(
    binding: ResidentProxyBinding,
    target: String,
    deadline: AbsoluteDeadline,
    first_datagram: Option<Bytes>,
) -> Result<VlessMuxLogicalStream, String> {
    let execution = binding.execution();
    let xudp = first_datagram.is_some();
    if !xudp
        && (execution.protocol != ResidentProtocolShape::VlessMux
            || execution.wrapper != ResidentStreamWrapperPlan::Mux)
    {
        return Err("VLESS mux owner received a non-mux execution plan".to_owned());
    }
    VMessMetadata::parse(if xudp { "udp" } else { "tcp" }, &target)
        .map_err(|error| format!("build VLESS mux target metadata: {error}"))?;
    let mut key = VlessMuxTransportKey::for_binding(&binding);
    key.xudp = xudp
        && binding
            .plan()
            .vless_mux
            .and_then(|mux| mux.xudp_limit())
            .is_some();
    let owner = vless_mux_generation(key.generation)?;
    let (pool, key_pin) = vless_mux_pool(&owner, key)?;
    loop {
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| "VLESS mux acquisition deadline elapsed".to_owned())?;
        let gate = time::timeout(remaining, pool.acquisition_gate.lock())
            .await
            .map_err(|_| "VLESS mux acquisition deadline elapsed".to_owned())?;
        if owner.closing.load(Ordering::Acquire) {
            return Err(format!(
                "VLESS mux generation {} is closing",
                owner.generation.get()
            ));
        }
        let selected = select_vless_mux_physical(&owner, &pool, &key_pin)?;
        if let Some((physical, permit)) = selected {
            drop(gate);
            return open_vless_mux_logical(physical, permit, target, deadline, first_datagram)
                .await;
        }
        let capacity = try_reserve_vless_mux_physical(&owner, &pool, &key_pin);
        if let Some(capacity) = capacity {
            drop(gate);
            let physical =
                build_vless_mux_physical(&owner, &pool, binding.clone(), key, deadline, capacity)
                    .await?;
            let permit = physical.reserve_logical(&owner, &key_pin).ok_or_else(|| {
                "new VLESS mux physical rejected its first logical stream".to_owned()
            })?;
            return open_vless_mux_logical(physical, permit, target, deadline, first_datagram)
                .await;
        }
        let mut notified = Box::pin(owner.changed.notified());
        notified.as_mut().enable();
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| "VLESS mux capacity deadline elapsed".to_owned())?;
        drop(gate);
        owner
            .metrics
            .cumulative_capacity_waits
            .fetch_add(1, Ordering::Relaxed);
        time::timeout(remaining, notified)
            .await
            .map_err(|_| "VLESS mux capacity deadline elapsed".to_owned())?;
    }
}

pub(super) fn select_vless_mux_physical(
    owner: &Arc<VlessMuxGenerationOwner>,
    pool: &Arc<VlessMuxTransportPool>,
    key_pin: &OwnerKeyPin,
) -> Result<Option<(Arc<VlessMuxPhysicalHandle>, VlessMuxLogicalPermit)>, String> {
    let mut physical = pool
        .physical
        .lock()
        .map_err(|_| "VLESS mux physical pool lock poisoned".to_owned())?;
    physical.retain(|candidate| !candidate.closed.load(Ordering::Acquire));
    loop {
        let Some(candidate) = least_loaded_vless_mux_physical(
            &physical,
            owner.resources.logical_streams_per_physical(),
        ) else {
            return Ok(None);
        };
        let candidate = Arc::clone(candidate);
        if let Some(permit) = candidate.reserve_logical(owner, key_pin) {
            return Ok(Some((candidate, permit)));
        }
    }
}

pub(super) fn least_loaded_vless_mux_physical(
    physical: &[Arc<VlessMuxPhysicalHandle>],
    logical_stream_limit: usize,
) -> Option<&Arc<VlessMuxPhysicalHandle>> {
    let mut selected = None;
    let mut least_active = usize::MAX;
    for candidate in physical {
        if candidate.closed.load(Ordering::Acquire) || !candidate.accepting.load(Ordering::Acquire)
        {
            continue;
        }
        let active = candidate.active_logical.load(Ordering::Relaxed);
        if active >= logical_stream_limit.min(candidate.logical_stream_limit)
            || active >= least_active
        {
            continue;
        }
        selected = Some(candidate);
        least_active = active;
    }
    selected
}

pub(super) fn try_reserve_vless_mux_physical(
    owner: &Arc<VlessMuxGenerationOwner>,
    pool: &Arc<VlessMuxTransportPool>,
    key_pin: &OwnerKeyPin,
) -> Option<VlessMuxPhysicalCapacityGuard> {
    if pool.physical_count.load(Ordering::Relaxed)
        >= owner.resources.physical_connections_per_owner()
    {
        owner
            .metrics
            .physical_limit_rejections
            .fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let mut current = owner.metrics.reserved_physical.load(Ordering::Relaxed);
    let reserved = loop {
        if current >= owner.resources.physical_connection_limit() {
            owner
                .metrics
                .physical_limit_rejections
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        match owner.metrics.reserved_physical.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => break current + 1,
            Err(observed) => current = observed,
        }
    };
    pool.physical_count.fetch_add(1, Ordering::Relaxed);
    update_high_water(&owner.metrics.high_water_reserved_physical, reserved);
    Some(VlessMuxPhysicalCapacityGuard {
        key_pin: key_pin.clone(),
        owner: Arc::downgrade(owner),
        pool: Arc::downgrade(pool),
    })
}

async fn open_vless_mux_logical(
    physical: Arc<VlessMuxPhysicalHandle>,
    permit: VlessMuxLogicalPermit,
    target: String,
    deadline: AbsoluteDeadline,
    first_datagram: Option<Bytes>,
) -> Result<VlessMuxLogicalStream, String> {
    let (response, receiver) = oneshot::channel();
    let command = VlessMuxPhysicalCommand::Open(VlessMuxOpenCommand {
        target,
        first_datagram,
        deadline,
        permit,
        response,
    });
    let remaining = deadline
        .remaining_at(Instant::now())
        .ok_or_else(|| "VLESS mux logical open deadline elapsed".to_owned())?;
    match time::timeout(remaining, physical.sender.send(command)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => {
            physical
                .metrics
                .command_queue_rejections
                .fetch_add(1, Ordering::Relaxed);
            return Err("VLESS mux physical command channel closed".to_owned());
        }
        Err(_) => {
            physical
                .metrics
                .command_queue_rejections
                .fetch_add(1, Ordering::Relaxed);
            return Err("VLESS mux logical command deadline elapsed".to_owned());
        }
    }
    let remaining = deadline
        .remaining_at(Instant::now())
        .ok_or_else(|| "VLESS mux logical open deadline elapsed".to_owned())?;
    time::timeout(remaining, receiver)
        .await
        .map_err(|_| "VLESS mux logical open deadline elapsed".to_owned())?
        .map_err(|_| "VLESS mux physical stopped during logical open".to_owned())?
}
