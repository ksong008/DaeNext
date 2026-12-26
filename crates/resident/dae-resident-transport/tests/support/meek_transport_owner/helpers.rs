use super::*;

pub fn start_meek_transport_generation_owner(
    generation: u64,
    stop: SharedResidentStopSignal,
    thread_stack_bytes: usize,
    runtime_worker_threads: usize,
) -> Result<(MeekTransportGenerationOwnerHandle, JoinHandle<()>), String> {
    start_meek_transport_generation_owner_with_resources(
        generation,
        stop,
        thread_stack_bytes,
        runtime_worker_threads,
        MeekTransportResourceProfile::selected(),
    )
}

pub fn start_meek_transport_generation_owner_for_test(
    generation: u64,
    stop: SharedResidentStopSignal,
    thread_stack_bytes: usize,
    runtime_worker_threads: usize,
    resources: MeekTransportResourceProfile,
) -> Result<(MeekTransportGenerationOwnerHandle, JoinHandle<()>), String> {
    start_meek_transport_generation_owner_with_resources(
        generation,
        stop,
        thread_stack_bytes,
        runtime_worker_threads,
        resources,
    )
}

pub(super) fn start_meek_transport_generation_owner_with_resources(
    generation: u64,
    stop: SharedResidentStopSignal,
    thread_stack_bytes: usize,
    runtime_worker_threads: usize,
    resources: MeekTransportResourceProfile,
) -> Result<(MeekTransportGenerationOwnerHandle, JoinHandle<()>), String> {
    let runtime_worker_threads = runtime_worker_threads.max(1);
    let runtime = if runtime_worker_threads == 1 {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
    } else {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(runtime_worker_threads)
            .thread_name("resident-meek-transport-runtime")
            .thread_stack_size(thread_stack_bytes)
            .enable_io()
            .enable_time()
            .build()
    }
    .map_err(|error| format!("build Meek transport owner runtime: {error}"))?;
    let owner = Arc::new(MeekTransportGenerationOwner {
        generation: OwnerGeneration::new(generation),
        closing: AtomicBool::new(false),
        runtime: runtime.handle().clone(),
        runtime_worker_threads,
        uses_shared_data_plane_executor: false,
        pools: Mutex::new(HashMap::new()),
        quiescent: Arc::new(Notify::new()),
        builds: Mutex::new(HashMap::new()),
        resources,
        metrics: Arc::new(MeekTransportMetrics::default()),
        changed: Notify::new(),
        next_build_id: AtomicU64::new(1),
    });
    register_meek_transport_generation(&owner)?;
    let thread_owner = Arc::clone(&owner);
    let thread = std::thread::Builder::new()
        .name(format!("resident-meek-transport-owner-{generation}"))
        .stack_size(thread_stack_bytes)
        .spawn(move || {
            runtime.block_on(async move {
                let interval = thread_owner.resources.idle_janitor_interval();
                let mut janitor = time::interval(interval);
                janitor.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
                let mut stop_listener = stop.listener();
                loop {
                    tokio::select! {
                        _ = stop_listener.cancelled() => break,
                        _ = janitor.tick() => prune_expired_meek_idle(&thread_owner),
                        _ = thread_owner.quiescent.notified() => prune_empty_meek_keys(&mut cleanup_lock(&thread_owner.pools)),
                    }
                }
                thread_owner.closing.store(true, Ordering::Release);
                unregister_meek_transport_generation(&thread_owner);
                cleanup_meek_transport_owner(&thread_owner).await;
            });
        })
        .map_err(|error| {
            unregister_meek_transport_generation(&owner);
            format!("spawn Meek transport owner runtime: {error}")
        })?;
    Ok((MeekTransportGenerationOwnerHandle { owner }, thread))
}
