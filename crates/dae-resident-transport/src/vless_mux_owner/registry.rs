use super::*;

#[cfg(any(test, feature = "test-support"))]
pub fn start_vless_mux_generation_owner(
    generation: u64,
    stop: SharedResidentStopSignal,
    thread_stack_bytes: usize,
    runtime_worker_threads: usize,
) -> Result<(VlessMuxGenerationOwnerHandle, JoinHandle<()>), String> {
    start_vless_mux_generation_owner_with_resources(
        generation,
        stop,
        thread_stack_bytes,
        runtime_worker_threads,
        VlessMuxOwnerResourceProfile::selected(),
    )
}

#[cfg(any(test, feature = "test-support"))]
pub fn start_vless_mux_generation_owner_for_test(
    generation: u64,
    stop: SharedResidentStopSignal,
    thread_stack_bytes: usize,
    runtime_worker_threads: usize,
    resources: VlessMuxOwnerResourceProfile,
) -> Result<(VlessMuxGenerationOwnerHandle, JoinHandle<()>), String> {
    start_vless_mux_generation_owner_with_resources(
        generation,
        stop,
        thread_stack_bytes,
        runtime_worker_threads,
        resources,
    )
}

#[cfg(any(test, feature = "test-support"))]
fn start_vless_mux_generation_owner_with_resources(
    generation: u64,
    stop: SharedResidentStopSignal,
    thread_stack_bytes: usize,
    runtime_worker_threads: usize,
    resources: VlessMuxOwnerResourceProfile,
) -> Result<(VlessMuxGenerationOwnerHandle, JoinHandle<()>), String> {
    let runtime_worker_threads = runtime_worker_threads.max(1);
    let runtime = if runtime_worker_threads == 1 {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(runtime_worker_threads)
            .thread_name("resident-vless-mux-runtime")
            .thread_stack_size(thread_stack_bytes)
            .enable_io()
            .enable_time()
            .build()
    }
    .map_err(|error| format!("build VLESS mux owner runtime: {error}"))?;
    let owner = Arc::new(VlessMuxGenerationOwner {
        generation: OwnerGeneration::new(generation),
        closing: AtomicBool::new(false),
        runtime: runtime.handle().clone(),
        runtime_worker_threads,
        uses_shared_data_plane_executor: false,
        pools: Mutex::new(HashMap::new()),
        quiescent: Arc::new(tokio::sync::Notify::new()),
        builds: Mutex::new(HashMap::new()),
        resources,
        metrics: Arc::new(VlessMuxOwnerMetrics::default()),
        changed: tokio::sync::Notify::new(),
        next_build_id: AtomicU64::new(1),
        next_physical_id: AtomicU64::new(1),
    });
    register_vless_mux_generation(&owner)?;
    let thread_owner = Arc::clone(&owner);
    let thread = std::thread::Builder::new()
        .name(format!("resident-vless-mux-owner-{generation}"))
        .stack_size(thread_stack_bytes)
        .spawn(move || {
            runtime.block_on(async move {
                let mut janitor = time::interval(thread_owner.resources.idle_janitor_interval());
                janitor.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
                let mut stop_listener = stop.listener();
                loop {
                    tokio::select! {
                        _ = stop_listener.cancelled() => break,
                        _ = janitor.tick() => prune_vless_mux_owner(&thread_owner),
                        _ = thread_owner.quiescent.notified() => prune_empty_vless_mux_keys(&mut cleanup_lock(&thread_owner.pools)),
                    }
                }
                thread_owner.closing.store(true, Ordering::Release);
                unregister_vless_mux_generation(&thread_owner);
                cleanup_vless_mux_owner(&thread_owner).await;
            });
        })
        .map_err(|error| {
            unregister_vless_mux_generation(&owner);
            format!("spawn VLESS mux owner runtime: {error}")
        })?;
    Ok((VlessMuxGenerationOwnerHandle { owner }, thread))
}

pub fn start_vless_mux_generation_owner_on(
    runtime: &tokio::runtime::Handle,
    generation: u64,
    stop: SharedResidentStopSignal,
    runtime_worker_threads: usize,
) -> Result<(VlessMuxGenerationOwnerHandle, tokio::task::JoinHandle<()>), String> {
    let owner = Arc::new(VlessMuxGenerationOwner {
        generation: OwnerGeneration::new(generation),
        closing: AtomicBool::new(false),
        runtime: runtime.clone(),
        runtime_worker_threads: runtime_worker_threads.max(1),
        uses_shared_data_plane_executor: true,
        pools: Mutex::new(HashMap::new()),
        quiescent: Arc::new(tokio::sync::Notify::new()),
        builds: Mutex::new(HashMap::new()),
        resources: VlessMuxOwnerResourceProfile::selected(),
        metrics: Arc::new(VlessMuxOwnerMetrics::default()),
        changed: tokio::sync::Notify::new(),
        next_build_id: AtomicU64::new(1),
        next_physical_id: AtomicU64::new(1),
    });
    register_vless_mux_generation(&owner)?;
    let task_owner = Arc::clone(&owner);
    let task = runtime.spawn(async move {
        let mut janitor = time::interval(task_owner.resources.idle_janitor_interval());
        janitor.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        let mut stop_listener = stop.listener();
        loop {
            tokio::select! {
                _ = stop_listener.cancelled() => break,
                _ = janitor.tick() => prune_vless_mux_owner(&task_owner),
                _ = task_owner.quiescent.notified() => prune_empty_vless_mux_keys(&mut cleanup_lock(&task_owner.pools)),
            }
        }
        task_owner.closing.store(true, Ordering::Release);
        unregister_vless_mux_generation(&task_owner);
        cleanup_vless_mux_owner(&task_owner).await;
    });
    Ok((VlessMuxGenerationOwnerHandle { owner }, task))
}

pub(super) fn register_vless_mux_generation(
    owner: &Arc<VlessMuxGenerationOwner>,
) -> Result<(), String> {
    let mut generations = VLESS_MUX_TRANSPORT_GENERATIONS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .map_err(|_| "VLESS mux generation registry lock poisoned".to_owned())?;
    generations.retain(|_, owner| owner.strong_count() > 0);
    if generations
        .get(&owner.generation.get())
        .and_then(Weak::upgrade)
        .is_some_and(|registered| !registered.closing.load(Ordering::Acquire))
    {
        return Err(format!(
            "VLESS mux generation {} is already active",
            owner.generation.get()
        ));
    }
    generations.insert(owner.generation.get(), Arc::downgrade(owner));
    Ok(())
}

pub(super) fn unregister_vless_mux_generation(owner: &Arc<VlessMuxGenerationOwner>) {
    if let Some(generations) = VLESS_MUX_TRANSPORT_GENERATIONS.get() {
        let mut generations = cleanup_lock(generations);
        if generations
            .get(&owner.generation.get())
            .and_then(Weak::upgrade)
            .is_some_and(|registered| Arc::ptr_eq(&registered, owner))
        {
            generations.remove(&owner.generation.get());
        }
    }
}

pub(super) fn vless_mux_generation(
    generation: OwnerGeneration,
) -> Result<Arc<VlessMuxGenerationOwner>, String> {
    let owner = VLESS_MUX_TRANSPORT_GENERATIONS
        .get()
        .and_then(|generations| generations.lock().ok())
        .and_then(|generations| generations.get(&generation.get()).and_then(Weak::upgrade))
        .ok_or_else(|| format!("VLESS mux generation {} is unavailable", generation.get()))?;
    if owner.closing.load(Ordering::Acquire) {
        return Err(format!(
            "VLESS mux generation {} is closing",
            generation.get()
        ));
    }
    Ok(owner)
}

pub(super) fn vless_mux_pool(
    owner: &Arc<VlessMuxGenerationOwner>,
    key: VlessMuxTransportKey,
) -> Result<(Arc<VlessMuxTransportPool>, OwnerKeyPin), String> {
    let mut pools = owner
        .pools
        .lock()
        .map_err(|_| "VLESS mux owner map lock poisoned".to_owned())?;
    if owner.closing.load(Ordering::Acquire) {
        return Err("VLESS mux owner is closing".to_owned());
    }
    if !pools.contains_key(&key) && pools.len() >= owner.resources.owner_limit() {
        prune_empty_vless_mux_keys(&mut pools);
    }
    if let Some(pool) = pools.get(&key) {
        return Ok((Arc::clone(pool), pool.usage.pin()));
    }
    if pools.len() >= owner.resources.owner_limit() {
        owner
            .metrics
            .owner_limit_rejections
            .fetch_add(1, Ordering::Relaxed);
        return Err(format!(
            "VLESS mux owner key budget is full ({})",
            owner.resources.owner_limit()
        ));
    }
    let pool = Arc::new(VlessMuxTransportPool::new(Arc::clone(&owner.quiescent)));
    let pin = pool.usage.pin();
    pools.insert(key, Arc::clone(&pool));
    Ok((pool, pin))
}
