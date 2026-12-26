use super::*;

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

pub(super) fn start_vless_mux_generation_owner_with_resources(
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
