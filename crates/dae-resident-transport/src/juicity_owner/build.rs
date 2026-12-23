use super::*;

pub(super) fn spawn_juicity_transport_build(
    pool: &mut JuicityOwnerPool,
    tasks: &mut JoinSet<JuicityOwnerTaskCompletion>,
    physical_slots: &mut usize,
    next_instance_id: &mut u64,
    resources: JuicityOwnerResourceProfile,
    metrics: Arc<JuicityOwnerMetrics>,
    session_cache: Option<dae_outbound_quic::boring_quic::BoringQuicSessionCache>,
) {
    pool.building = true;
    *physical_slots += 1;
    metrics.active_builds.fetch_add(1, Ordering::Relaxed);
    metrics.cumulative_builds.fetch_add(1, Ordering::Relaxed);
    let instance_id = *next_instance_id;
    *next_instance_id = next_instance_id.wrapping_add(1).max(1);
    let build = pool
        .waiters
        .front()
        .expect("a Juicity build has its elected waiter");
    let key = build.key.clone();
    let binding = build.binding.clone();
    let caller = build.caller;
    let deadline = build.deadline;
    let extra = build.extra.clone();
    tasks.spawn(async move {
        JuicityOwnerTaskCompletion::Build(JuicityBuildCompletion {
            key,
            result: build_juicity_transport(
                binding,
                caller,
                deadline,
                instance_id,
                resources,
                metrics,
                session_cache,
            )
            .await
            .map(|mut transport| {
                transport.extra = extra;
                transport
            }),
        })
    });
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_juicity_build_completion(
    completion: JuicityBuildCompletion,
    pools: &mut HashMap<JuicityOwnerKey, JuicityOwnerPool>,
    cooldowns: &mut VecDeque<(JuicityOwnerKey, Instant)>,
    tasks: &mut JoinSet<JuicityOwnerTaskCompletion>,
    physical_slots: &mut usize,
    next_instance_id: &mut u64,
    resources: JuicityOwnerResourceProfile,
    metrics: Arc<JuicityOwnerMetrics>,
    session_cache: Option<dae_outbound_quic::boring_quic::BoringQuicSessionCache>,
) {
    let Some(pool) = pools.get_mut(&completion.key) else {
        return;
    };
    pool.building = false;
    match completion.result {
        Ok(transport) => {
            *physical_slots += 1;
            metrics.physical_owner_opened();
            let connection = transport.shared.connection.clone();
            let instance_id = transport.shared.instance_id;
            let key = completion.key.clone();
            let extra = transport.extra.clone();
            tasks.spawn(async move {
                let _ = quic_parallel::watch(extra, connection.clone(), connection.closed()).await;
                JuicityOwnerTaskCompletion::Closed(JuicityCloseEvent { key, instance_id })
            });
            pool.transports.push(transport);
            while let Some(waiter) = pool.waiters.pop_front() {
                if waiter.deadline.remaining_at(Instant::now()).is_none() {
                    metrics.waiter_removed();
                    let _ = waiter
                        .response
                        .send(Err("Juicity owner acquisition deadline elapsed".to_owned()));
                } else if let Some(lease) = pool.try_lease(&waiter.extra) {
                    metrics.waiter_removed();
                    let _ = waiter.response.send(Ok(lease));
                } else {
                    if waiter.extra.is_some() {
                        metrics.waiter_removed();
                        let _ = waiter
                            .response
                            .send(Err("Juicity parallel transport full".to_owned()));
                        continue;
                    }
                    pool.waiters.push_front(waiter);
                    break;
                }
            }
            if !pool.waiters.is_empty() {
                if pool.transports.len() >= resources.connections_per_pool() {
                    metrics
                        .pool_capacity_rejections
                        .fetch_add(pool.waiters.len() as u64, Ordering::Relaxed);
                    while let Some(waiter) = pool.waiters.pop_front() {
                        metrics.waiter_removed();
                        let _ = waiter.response.send(Err(format!(
                            "Juicity connection pool is at its bounded capacity ({})",
                            resources.connections_per_pool()
                        )));
                    }
                } else if *physical_slots >= resources.owner_limit() {
                    metrics
                        .owner_limit_rejections
                        .fetch_add(pool.waiters.len() as u64, Ordering::Relaxed);
                    while let Some(waiter) = pool.waiters.pop_front() {
                        metrics.waiter_removed();
                        let _ = waiter.response.send(Err(format!(
                            "Juicity physical owner budget is full ({})",
                            resources.owner_limit()
                        )));
                    }
                } else {
                    spawn_juicity_transport_build(
                        pool,
                        tasks,
                        physical_slots,
                        next_instance_id,
                        resources,
                        Arc::clone(&metrics),
                        session_cache,
                    );
                }
            }
        }
        Err(error) => {
            let parallel = pool.waiters.front().is_some_and(|w| w.extra.is_some());
            metrics
                .cumulative_build_failures
                .fetch_add(1, Ordering::Relaxed);
            while let Some(waiter) = pool.waiters.pop_front() {
                metrics.waiter_removed();
                let _ = waiter.response.send(Err(error.clone()));
            }
            if parallel {
                remove_empty_juicity_pool(&completion.key, pools, &metrics);
                return;
            }
            if cooldowns.len() >= resources.owner_limit() {
                cooldowns.pop_front();
            }
            cooldowns.push_back((
                completion.key.clone(),
                Instant::now() + resources.retry_cooldown(),
            ));
            remove_empty_juicity_pool(&completion.key, pools, &metrics);
        }
    }
}

pub(super) fn remove_empty_juicity_pool(
    key: &JuicityOwnerKey,
    pools: &mut HashMap<JuicityOwnerKey, JuicityOwnerPool>,
    metrics: &JuicityOwnerMetrics,
) {
    let removable = pools.get(key).is_some_and(|pool| {
        !pool.building && pool.transports.is_empty() && pool.waiters.is_empty()
    });
    if removable {
        pools.remove(key);
        metrics.pool_closed();
    }
}

async fn build_juicity_transport(
    binding: ResidentProxyBinding,
    caller: QuicEndpointCallerClass,
    deadline: AbsoluteDeadline,
    instance_id: u64,
    resources: JuicityOwnerResourceProfile,
    metrics: Arc<JuicityOwnerMetrics>,
    session_cache: Option<dae_outbound_quic::boring_quic::BoringQuicSessionCache>,
) -> Result<JuicityOwnedTransport, String> {
    let proxy = binding.plan();
    let ResidentProxyProtocolPlan::JuicityQuicTcp {
        uuid,
        password,
        allow_insecure,
        congestion,
        pinned_certchain_sha256,
    } = &proxy.handler
    else {
        return Err("Juicity owner received a non-Juicity proxy shape".to_owned());
    };
    let started = Instant::now();
    let ResidentConnectedQuicEndpoint {
        endpoint,
        connection,
        ..
    } = open_juicity_quic_connection_candidates_async(
        &binding,
        *allow_insecure,
        pinned_certchain_sha256,
        *congestion,
        deadline,
        caller,
        session_cache,
    )
    .await?;
    let cancellation_guard = endpoint.cancellation_guard();
    let Some(remaining) = deadline.remaining_at(Instant::now()) else {
        endpoint.mark_failed();
        endpoint.close(0_u32.into(), b"juicity auth deadline elapsed");
        wait_quic_endpoint_idle_after_close(&endpoint).await;
        return Err("Juicity owner authentication deadline elapsed".to_owned());
    };
    let (auth_report, auth_stream) = match time::timeout(
        remaining,
        authenticate_juicity_connection(&connection, uuid, password),
    )
    .await
    {
        Ok(Ok(auth)) => auth,
        Ok(Err(err)) => {
            endpoint.mark_failed();
            endpoint.close(0_u32.into(), b"juicity owner auth failed");
            wait_quic_endpoint_idle_after_close(&endpoint).await;
            return Err(format!("authenticate Juicity owner: {err}"));
        }
        Err(_) => {
            endpoint.mark_failed();
            endpoint.close(0_u32.into(), b"juicity owner auth timeout");
            wait_quic_endpoint_idle_after_close(&endpoint).await;
            return Err("Juicity owner authentication deadline elapsed".to_owned());
        }
    };
    cancellation_guard.disarm();
    endpoint.mark_ready();
    let connect_elapsed = started.elapsed();
    metrics
        .max_connect_auth_us
        .fetch_max(connect_elapsed.as_micros() as u64, Ordering::Relaxed);
    Ok(JuicityOwnedTransport {
        extra: None,
        shared: Arc::new(JuicitySharedTransport {
            connect_elapsed,
            demand: Arc::default(),
            connection,
            instance_id,
            active_leases: AtomicUsize::new(0),
            usable_streams: resources.usable_streams_per_connection().max(1),
            auth_token_nonzero: auth_report.auth_token_nonzero,
            metrics,
        }),
        endpoint,
        auth_stream,
    })
}
