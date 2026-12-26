use super::*;

impl JuicityOwnerRegistryHandle {
    pub async fn acquire(
        &self,
        binding: ResidentProxyBinding,
        caller: QuicEndpointCallerClass,
        deadline: AbsoluteDeadline,
    ) -> Result<JuicityTransportLease, String> {
        let started = Instant::now();
        let result = self.acquire_transport(binding, caller, deadline).await;
        self.metrics
            .max_acquire_us
            .fetch_max(started.elapsed().as_micros() as u64, Ordering::Relaxed);
        result
    }

    async fn acquire_transport(
        &self,
        binding: ResidentProxyBinding,
        caller: QuicEndpointCallerClass,
        deadline: AbsoluteDeadline,
    ) -> Result<JuicityTransportLease, String> {
        if caller != QuicEndpointCallerClass::TcpData
            || self.resources
                == JuicityOwnerResourceProfile::from_runtime_profile(
                    dae_resident_core::ResidentRuntimeProfile::LowMemory,
                )
        {
            return self.acquire_owner(binding, caller, deadline, None).await;
        }
        let primary = self
            .acquire_owner(binding.clone(), caller, deadline, None)
            .await?;
        if primary._stream.is_some() {
            return Ok(primary);
        }
        let owner = &primary.shared;
        let (stream, secondary) = owner
            .demand
            .select(deadline, |extra, until| {
                self.acquire_owner(binding, caller, until, Some(extra))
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
        extra: Option<Arc<Extra>>,
    ) -> Result<JuicityTransportLease, String> {
        let key = JuicityOwnerKey::for_binding(&binding)?;
        if key.generation != self.generation {
            return Err(format!(
                "Juicity owner generation mismatch: requested={} active={}",
                key.generation.get(),
                self.generation.get()
            ));
        }
        let (response, receiver) = oneshot::channel();
        let command = JuicityOwnerCommand::Acquire(JuicityAcquireCommand {
            extra,
            key,
            binding,
            caller,
            deadline,
            response,
        });
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| "Juicity owner acquisition deadline elapsed".to_owned())?;
        time::timeout(remaining, self.sender.send(command))
            .await
            .map_err(|_| "Juicity owner command deadline elapsed".to_owned())?
            .map_err(|_| "Juicity owner registry is closed".to_owned())?;
        let remaining = deadline
            .remaining_at(Instant::now())
            .ok_or_else(|| "Juicity owner acquisition deadline elapsed".to_owned())?;
        time::timeout(remaining, receiver)
            .await
            .map_err(|_| "Juicity owner acquisition deadline elapsed".to_owned())?
            .map_err(|_| "Juicity owner registry stopped during acquisition".to_owned())?
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_juicity_acquire(
    command: JuicityAcquireCommand,
    pools: &mut HashMap<JuicityOwnerKey, JuicityOwnerPool>,
    cooldowns: &mut VecDeque<(JuicityOwnerKey, Instant)>,
    tasks: &mut JoinSet<JuicityOwnerTaskCompletion>,
    physical_slots: &mut usize,
    next_instance_id: &mut u64,
    resources: JuicityOwnerResourceProfile,
    metrics: Arc<JuicityOwnerMetrics>,
    session_cache: Option<dae_outbound_quic::boring_quic::BoringQuicSessionCache>,
) {
    let now = Instant::now();
    while cooldowns.front().is_some_and(|(_, expiry)| *expiry <= now) {
        cooldowns.pop_front();
    }
    if cooldowns
        .iter()
        .any(|(key, expiry)| key == &command.key && *expiry > now)
    {
        metrics
            .retry_cooldown_rejections
            .fetch_add(1, Ordering::Relaxed);
        let _ = command.response.send(Err(format!(
            "Juicity owner retry cooldown is active for {}",
            command.key.report_identity()
        )));
        return;
    }

    if let Some(pool) = pools.get(&command.key)
        && let Some(lease) = pool.try_lease(&command.extra)
    {
        metrics.cumulative_reuses.fetch_add(1, Ordering::Relaxed);
        let _ = command.response.send(Ok(lease));
        return;
    }

    if command.extra.is_some()
        && pools
            .get(&command.key)
            .is_none_or(|pool| pool.transports.len() != 1 || pool.transports[0].extra.is_some())
    {
        let _ = command
            .response
            .send(Err("Juicity parallel transport unavailable".to_owned()));
        return;
    }
    let is_new_pool = !pools.contains_key(&command.key);
    let pool = pools
        .entry(command.key.clone())
        .or_insert_with(JuicityOwnerPool::new);
    if is_new_pool {
        metrics.pool_opened();
    }
    if pool.waiters.len() >= resources.command_queue_depth() {
        metrics
            .waiter_limit_rejections
            .fetch_add(1, Ordering::Relaxed);
        let _ = command
            .response
            .send(Err("Juicity owner waiter budget is full".to_owned()));
        return;
    }
    if pool.building
        && command.extra.is_some()
        && pool.waiters.front().is_some_and(|w| w.extra.is_none())
    {
        let _ = command
            .response
            .send(Err("Juicity connection pool is busy".to_owned()));
        return;
    }
    if pool.building {
        pool.waiters.push_back(command);
        metrics.waiter_queued();
        return;
    }
    if pool.transports.len() >= resources.connections_per_pool() {
        metrics
            .pool_capacity_rejections
            .fetch_add(1, Ordering::Relaxed);
        let _ = command.response.send(Err(format!(
            "Juicity connection pool is at its bounded capacity ({})",
            resources.connections_per_pool()
        )));
        return;
    }
    if *physical_slots >= resources.owner_limit() {
        metrics
            .owner_limit_rejections
            .fetch_add(1, Ordering::Relaxed);
        let _ = command.response.send(Err(format!(
            "Juicity physical owner budget is full ({})",
            resources.owner_limit()
        )));
        remove_empty_juicity_pool(&command.key, pools, &metrics);
        return;
    }

    pool.waiters.push_back(command);
    metrics.waiter_queued();
    spawn_juicity_transport_build(
        pool,
        tasks,
        physical_slots,
        next_instance_id,
        resources,
        metrics,
        session_cache,
    );
}
